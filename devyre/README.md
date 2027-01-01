# Devyre CLIProxyAPI

Devyre's fork of [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) (CPA). It pools several Claude subscriptions, plus optional Codex accounts, behind one endpoint on this PC. The endpoint is published only on the tailnet and serves a management panel with a quota ledger modeled on Theo's setup. T3 Code and Claude Code send their Claude traffic through it.

The design, the verified facts and the decisions behind this fork are in [PLAN.md](PLAN.md). Upstream's own documentation still applies to everything not listed here.

## What differs from upstream

- **Native Claude Agent SDK forwarding.** The TypeScript SDK launches the real Claude Code
  binary. Its `sdk-ts` entrypoint and optional `client-app/` suffix now take native forwarding
  when the usual request signals match. Client versions are recognized by format, independently
  of the synthetic baseline; native SDK/runtime headers keep their actual versions. This fixes
  Fable 5.2 rejecting a real 2.1.321 client after the router rewrote it as 2.1.280. Authentication,
  account identity and credential betas still come from the selected account; this classification
  grants no access. Explicit device-profile stabilization remains an operator override.
  No extra model calls or prompt material are added. The `devyre_claude_agent_sdk_test.go` tests
  in the executor and its helpers cover streaming, Messages, token counting, OAuth/API keys,
  subagents, cache markers, malformed envelopes and versions beyond the current release line.
  Anvil also tests the real SDK/CLI through this binary against a local Messages stand-in on
  both of Claude's release channels. Moving existing conversations off cloaking may rebuild
  their prompt cache once; subsequent turns retain the client's cache placement.

- **Embedded panel.** The panel is built into the binary and never downloaded or updated: a release of [the panel fork](https://github.com/Devyre/Cli-Proxy-API-Management-Center), which is upstream's panel plus chhoumann's quota ledger, a 7-day Claude headline with Fable hidden in the ledger, and a dark default theme. `update-panel.ps1` refreshes it, and `-tags devyre_nopanel` builds a server without it. It never serves the stock panel. See [Embedded panel](#embedded-panel).
- **T3 Code hub contract.** `TestT3Hub_*` pin the deprecated `/v0/management` endpoints that T3 Code's "CLIProxyAPI hub" decodes (`auth-files`, `api-call`, `reset-quota`), plus `/v8/management/requests/api-call`, which the panel uses. The auth-files listing also reports a Codex plan as `id_token.chatgpt_plan_type`, the key T3 reads, next to upstream's `id_token.plan_type`.
- **Quota readings and usage cache.** One in-memory store of quota readings, fed by response headers, by usage bodies passing through `api-call`, and by an idle-credential poller. A usage cache inside `APICall` keeps the panel, the T3 hub and the poller from tripping Claude's rate-limited usage endpoint. See [Routing and quota readings](#routing-and-quota-readings).
- **`expiring-first` routing.** A built-in strategy that places a new session on the credential whose quota would be lost soonest, among the credentials with headroom for it. Session affinity still keeps a thread on its credential. `GET /v8/management/routing/quota-readings` shows the ranking.
- **Focus an account.** `/v8/management/routing/focus` focuses one credential per provider, for a while or until removed. Under `expiring-first` it then takes every request it can serve, threads already bound to another credential included, so its weekly quota is burned before it resets. The focus survives restarts. See [Focus](#focus).
- **Deploy kit.** Docker Compose on loopback only, `tailscale serve` on port 8318, PowerShell scripts for secrets, start-up, backup and upstream syncs, and client snippets.
- **Tailnet-only and passwordless.** CPA is reachable only from this PC and the tailnet, and chosen tailnet devices plus this PC use it without a key (`management.tailnet-auth`). `exposure-check.ps1` verifies both. See [Tailnet-only and passwordless](#tailnet-only-and-passwordless).
- **Sidecar lifeline.** `-lifeline-stdin` lets a supervising process own the server's lifetime through stdin, in place of the 10-second keep-alive idle limit that upstream applies with `-password`; `-password-stdin` hands it the local password there, off the command line. The server then reports its listener on stdout, and `/keep-alive` proves it holds the password without anyone sending it. Off by default. See [Sidecar lifeline](#sidecar-lifeline).
- **Sealed auth files.** `-auth-files-key-stdin` keeps the credentials in `auth-dir` encrypted at rest with a key handed over on stdin after the password: AES-256-GCM, each file bound to its name, the plaintext files sealed at the first start with the key. Every auth file is written atomically, with or without a key. Off by default. See [Sealed auth files](#sealed-auth-files).
- **OAuth redirect port.** The Claude, Codex and Antigravity OAuth starts take an opt-in `redirect_port`, used for the authorize URL and the token exchange, so a caller with its own callback listener on an OS-assigned port never collides with whatever holds 54545, 1455 or 51121. Without it nothing changes. See [OAuth redirect port](#oauth-redirect-port).
- **Codex `response.interrupt`.** The router writes Codex's interrupt, unchanged, to the upstream socket its response runs on and never answers one with an error, and a Responses websocket client that leaves mid-response ends its upstream response at once, with or without steering. See [Codex response.interrupt](#codex-responseinterrupt).
- **A long limit ends a Codex turn at once.** While every credential that serves a model is held for a limit for more than two minutes, a Responses client is refused with the `usage_limit_reached` error OpenAI gives a used-up plan, and when it resets, over HTTP and as an `error` event on the websocket. Codex ended no turn on the router's own refusal: it slept until the reset. OpenAI's own limit is told on the websocket as well once no other account serves, and always holds the account. See [A long limit ends a Codex turn at once](#a-long-limit-ends-a-codex-turn-at-once) and [A used-up account is said at once when no other serves](#a-used-up-account-is-said-at-once-when-no-other-serves).
- **Codex models from OpenAI.** Each Codex account's models come from OpenAI itself, asked with the account's own credential for the Codex client version asking, so a model OpenAI released after the build is served without upstream's remote catalog. A model no credential serves is answered on the Responses websocket at once, not with a closed socket. See [Codex account models](#codex-account-models).
- **Claude models from Anthropic.** Each Claude account's models come from Anthropic too, asked with the account's own credential, so a model Anthropic releases is routed and listed the moment its accounts can use it, not after a third party's catalog and the next download. See [Claude account models](#claude-account-models).
- **Antigravity models from Google.** Each Antigravity account's models come from Google, asked with the account's own credential, and are served under the Gemini API's names too: a model family under its key, answered by the variant for the request's thinking level, and a retired model by its replacement, so Anvil needs no alias table for the names Google lists. See [Antigravity account models](#antigravity-account-models).
- **A sign-in's life.** Claude's and ChatGPT's refreshes go through one policy (`internal/auth/tokenrefresh`). Each credential keeps when its sign-in ends, from the provider's own answer, and its v8 listing says how the sign-in stands (`sign_in`). A refresh the provider refused for good ends the sign-in at once; one that failed in passing is tried again by why it failed. A refresh's tokens are saved before anything else, a failed save is tried until it lands, a stop waits for the refreshes in flight, one router holds an auth folder at a time, and refreshes spread out. A sign-in replaces the account's files under an earlier name, a ChatGPT account's under its earlier plan too. Routine per-request lines log at debug. See [A sign-in's life](#a-sign-ins-life).

### Fork-only files

Every file the fork adds. Together with the hotspots below, this is exactly the list that `git diff --stat upstream/main...main` prints.

| Path | Purpose |
|---|---|
| `devyre/PLAN.md` | Implementation plan and decision log |
| `devyre/README.md` | This file |
| `internal/testnetworks/testnetworks.go`, `testnetworks_test.go` | `Need`: a test that listens beyond loopback is skipped on Windows unless `ANVIL_TEST_NETWORKS=1`, as Windows Firewall asks whoever sits there about each new build of a test's program; and the check that every test that listens so calls it |
| `internal/runtime/executor/devyre_claude_agent_sdk_test.go` | Native SDK forwarding through Messages, streaming and token counting, preserving identity, tools and cache markers with one upstream call |
| `internal/runtime/executor/helps/devyre_claude_agent_sdk_test.go` | SDK envelope recognition, future and older client versions, malformed requests, native software headers |
| `devyre/clients/codex-config.toml` | Optional Codex CLI provider |
| `devyre/clients/powershell-profile.ps1` | Claude Code CLI wiring: `Enable-CpaPool`, `Disable-CpaPool`, `claude-direct`, `claudex` |
| `devyre/clients/claude-pool.cmd` | `claude-pool`: one Claude Code run through the pool. Works in any shell and needs no PowerShell execution policy change |
| `devyre/.gitattributes` | Keeps `*.cmd` files in CRLF for cmd.exe |
| `devyre/clients/t3-code.md` | Click-by-click T3 Code setup: hub, pooled Claude instance, Claude Direct |
| `devyre/deploy/.env.example` | Compose variables; copy it to the gitignored `.env` |
| `devyre/deploy/config.template.yaml` | Runtime config template (v8 layout) that `new-secrets.ps1` renders; `management.tailnet-auth` is on with empty, fail-closed lists |
| `devyre/deploy/docker-compose.yml` | Builds `cpa-devyre:current`; publishes 8317 on 127.0.0.1 only; mounts `CPA_HOME` at `/data` |
| `devyre/deploy/docker-compose.oauth.yml` | Overlay with the OAuth callback ports 54545 and 1455 (127.0.0.1); the scripts drop it when Windows has reserved them |
| `devyre/scripts/backup.ps1` | Archives `config.yaml`, `auths\` and `secrets\` |
| `devyre/scripts/cpa-common.ps1` | Helpers the scripts dot-source: native-command runner, tailscale and docker readers, HTTP and management API clients |
| `devyre/scripts/exposure-check.ps1` | PASS/FAIL report: loopback-only publishing, no LAN or Funnel exposure, the serve mapping and the passwordless policy; exits 1 on any FAIL |
| `devyre/scripts/new-secrets.ps1` | Creates the runtime folders and secrets, renders `config.yaml`, keeps `management.tailnet-auth` and restarts the container on `-Rotate`, saves the public URL |
| `devyre/scripts/sync-upstream.ps1` | Merges `upstream/main` into a sync branch and runs the checks |
| `devyre/scripts/tailnet-trust.ps1` | Writes `management.tailnet-auth` (allowed logins, devices and hosts) from `tailscale status` into the live config |
| `devyre/scripts/tailscale-serve.ps1` | Publishes CPA on the tailnet at `<machine>.<tailnet>.ts.net:8318` (HTTPS when Serve HTTPS is enabled, otherwise tailnet-only HTTP), verifies `/healthz` and repairs a serve entry left on an old tailnet name |
| `devyre/scripts/ensure-running.ps1` | Starts whatever is down: Docker Desktop, the `cpa` container, the tailnet serve entry |
| `devyre/scripts/install-autostart.ps1` | Registers the "Devyre CPA" scheduled task: `ensure-running.ps1` at sign-in and every 5 minutes |
| `devyre/start-cpa.cmd` | Double-click starter for `ensure-running.ps1` |
| `devyre/scripts/up.ps1` | Refuses to publish beyond 127.0.0.1, builds and tags the image, recreates the container, waits for `/healthz` and the panel |
| `devyre/scripts/update-panel.ps1` | Refreshes the embedded panel: a panel fork release through your own `gh` login, kept only when it matches the sha256 digest the release lists, or a clean local build of a clone; writes `management.html` and `panel.json` and never commits |
| `cmd/server/devyre_auth_seal.go` | Registers `-auth-files-key-stdin`, makes the key line the auth files' key, and seals the plaintext auth files at start (`devyreSealAuthDir`), refusing the key with a git, object or Postgres store |
| `cmd/server/devyre_auth_seal_test.go` | The flag is a boolean listed alone in the help and never takes the next argument as a value; the start seals the plaintext files only with a key and the file store |
| `cmd/server/devyre_lifeline.go` | Registers `-lifeline-stdin` and `-password-stdin`, and reads the password line for `main` |
| `cmd/server/devyre_stand_ins.go` | The `devyre_standins` build for tests alone: sends what the default transport and the hooked clients ask of another computer to the stand-in its writable folder names, resolves no name through DNS, takes no proxy from the environment and runs on the embedded model catalogs. See [A build for tests](#a-build-for-tests) |
| `cmd/server/devyre_stand_ins_test.go` | Under the tag: a request through the default transport reaches the stand-in, and no name resolves through DNS while `localhost` does |
| `internal/standin/standin.go` | `Transport`: the transport given, unchanged, unless a build for tests called `Use`; then every request to another host goes to the stand-in plainly, its path, query and headers kept, the host it was meant for in `X-Devyre-Stand-In-Host`. `ReadOrigin` takes the origin from `devyre-stand-in` in the writable folder, on this computer only |
| `internal/standin/standin_test.go` | Unchanged without a stand-in; with one, a provider's request reaches it whole and one to this computer goes as it was; an origin on another host, or none, sends nothing |
| `cmd/server/devyre_lifeline_test.go` | Both flags are booleans listed in the help output, argv scanning never takes the next argument as a value, and `-password-stdin` never goes with `-password` |
| `internal/api/devyre_lifeline.go` | `WithDevyreKeepAliveProbe`: `/keep-alive`, authenticated by the local password, without the idle watcher, answering challenges with `LifelineProof`; `WithDevyreListenReport`: `Start` reports its listener; `devyreServerState`, the fork's own server fields |
| `internal/api/devyre_lifeline_test.go` | The probe answers only the local password, starts no watcher, and adds nothing next to `WithKeepAliveEndpoint`; the proof vector; challenges answered on loopback only, never to a browser, bound to the address the request reached (through the real listener too); the listen report once, before the first connection, or with the error on a taken port |
| `internal/api/devyre_management_ban_test.go` | Over RESP, commands before `AUTH` never count toward the ban and five wrong passwords do |
| `internal/api/devyre_panel.go` | `devyreServePanel`: `/management.html` from the panel built into the binary, with its sha256 as the `ETag`, or from the file `MANAGEMENT_STATIC_PATH` names; 404 in a `devyre_nopanel` build; never downloads |
| `internal/api/devyre_panel_test.go` | Through the real server, with every request that leaves the machine refused and recorded: the embedded bytes, headers and a 304 revalidation with no request made and no file written (404 under `devyre_nopanel`), the `MANAGEMENT_STATIC_PATH` override, and 404 with `disable-control-panel` |
| `internal/api/devyre_routing_focus.go` | `devyreLoadRoutingFocus`: loads the focus file from the auth dir at start-up, never failing it; `devyreRegisterRoutingFocus`: the `/v8` routes |
| `internal/api/devyre_routing_focus_test.go` | The start-up load: an ended focus dropped, writes going to the same file, an invalid file starting empty |
| `internal/api/devyre_routing_focus_route_test.go` | The focus endpoints are on `/v8` only, behind management auth, and the readings report the focus |
| `internal/api/devyre_routing_readings_route_test.go` | The readings endpoint is on `/v8` only, behind management auth |
| `internal/api/devyre_t3_hub_contract_test.go` | `TestT3Hub_*`, the T3 Code hub contract |
| `internal/api/devyre_tailnet_auth.go` | Keyless proxy API for trusted requests (`proxy-api`), the key-only `/v1/ws` wrapper and the anti-framing headers of the panel pages |
| `internal/api/devyre_tailnet_auth_test.go` | Full-stack `tailnet-auth` tests through the real server and config loader: session endpoint, token-bearing routes, CORS, proxy principal, `/v1/ws`, framing, the tailnet name on the API port, the rendered proxy debug lines |
| `internal/api/handlers/management/devyre_auth_files.go` | `devyreAddAccountIdentity`: the auth-file listing's `account_uuid` and `organization_uuid` (what a Claude file's name hashes, so an app tells two organizations of one address apart where the name does not say); `devyreAddSignIn`: the v8 listing's `sign_in`, with since when its reads are refused (`reads_refused_since`), when a read last worked after a request's refusal (`read_works_at`) and when a read renewed its token in this hold of reads (`read_renewed_at`) |
| `internal/api/handlers/management/devyre_sign_in_listing_test.go` | The v8 listing's `sign_in` (its end, its access token's and whether the router renews it, how it stands, until when a 429 asked to wait where its Retry-After named it; empty with nothing to say), which the v0 listing leaves out |
| `internal/api/handlers/management/devyre_auth_seal_test.go` | With a key, through the routes: an upload stored sealed, the listing's `account_uuid` and `organization_uuid`, a download answering the JSON, a status change written sealed |
| `internal/api/handlers/management/devyre_auth_files_test.go` | The listing's account and organization from a credential's metadata, trimmed, neither where none is known |
| `internal/api/handlers/management/devyre_earlier_files_test.go` | Through Codex's OAuth route: the account's files under its earlier plan and a legacy name replaced, another workspace's kept; `saveTokenRecord` failing when an earlier file cannot be removed, the new one saved |
| `internal/api/handlers/management/devyre_codex_recovery_test.go` | Through `APICall` and the poller: a fresh usage response lifts a ChatGPT account's usage-limit hold; one that shows a limit reached anywhere, a cached one and a malformed one do not; a per-minute rate limit stands; another account's usage lifts nothing |
| `internal/api/handlers/management/devyre_oauth_redirect.go` | `redirect_port` on the Claude, Codex and Antigravity OAuth starts: parsing, the refusals, and the redirect-aware authorize URL and exchange; `long_lived` on Claude's |
| `internal/api/handlers/management/devyre_carry.go`, `devyre_carry_test.go` | A long-lived token carried to the account's other computers: given out (`DevyreCarryOut`), kept as this router's own once checked with the API (`DevyreCarryIn`, `devyreCheckCarriedToken`), a held one released, held on or ended at once (`DevyreCarryRelease`), marked for the account it is held for (`DevyreCarryMark`), put back where the carried one ended before it served (`DevyreCarryRestore`), what another computer found of it (`DevyreCarryRefused`): "A long-lived token on every computer" |
| `internal/api/handlers/management/devyre_held_tokens.go`, `devyre_held_tokens_test.go` | The ledger of the long-lived tokens held for the account's other computers, which outlives the token file: held, released, renewed, ended once due (`devyreSettleHeld`), listed (`held_tokens`); the removal's modes and the attack on the carry's first and second rounds (M1, M2, m1, m2, a tie; a 429 never swaps, an own token ended only once its carried replacement served, an end that got no answer asked again, the accounts a token is held for), and the third attack (a removal's own end that got no answer asked again; ended at once on a removal from every computer; held for an account left, forgotten at the backstop, never ended; a ledger that cannot be read failing no removal; a replaced token the ledger cannot keep still waiting; the replaced token put back), and the fourth (a ledger sealed with another key set aside; an own token never shared ended rather than forgotten; one held for an account left never put back) as tests |
| `internal/api/handlers/management/devyre_long_lived.go`, `devyre_long_lived_test.go` | A long-lived token ended at Anthropic as the router lets go of it: a deletion (`devyreDeleteAuthFileByName`, answered `long_lived_token`) and a sign-in that replaces it (`devyreKeepReplacedTokens`, kept in the file until due, `devyreSettleReplacedTokens`) |
| `internal/api/handlers/management/devyre_long_lived_refusals.go`, `devyre_long_lived_refusals_test.go` | The long-lived tokens Claude refused, by account, kept in the auth folder: a day of four-week sign-ins for the account refused alone (`devyreNoteSignInKind`, `devyreNoteSpentRefusal`); what a Claude start asks for, four weeks too after a refusal of its sequence's (`devyreClaudeSignInKind`, `long_life_refused`) |
| `internal/api/handlers/management/devyre_passed_readings.go` | `POST /v8/management/routing/quota-readings`: an inference-only Claude credential's reading another computer took, into the quota store as `passed` |
| `internal/api/handlers/management/devyre_first_reading.go`, `devyre_first_reading_test.go` | `POST /v8/management/routing/quota-readings/ask`: the first reading of an inference-only account no request reached, asked for |
| `internal/api/handlers/management/devyre_oauth_redirect_test.go` | Through `StartOAuthV8`: the default redirects unchanged, the moved ones per provider, every refused value and the `is_webui` combination, a Codex exchange that uses the moved redirect, and a service that cannot move it |
| `internal/api/handlers/management/devyre_quota_observer.go` | Idle-credential usage poller; also forgets the readings and the focus of removed credentials A long-lived Claude token is never polled. |
| `internal/api/handlers/management/devyre_quota_observer_test.go` | Poller scheduling, min-gap, backoff and pruning tests |
| `internal/api/handlers/management/devyre_quota_reset.go` | `devyreResetAt` and `devyreQuotaReset`: a cooldown reset may name when the quota started over (`observed_before`); a quota rejection since then keeps every hold (`kept`), else the holds go with the readings observed up to then, and the cached usage is taken for stale |
| `internal/api/handlers/management/devyre_quota_reset_test.go` | Through `ResetQuota`: the readings and the rejection's header signals gone, the next usage read sent upstream and recorded, another credential untouched; a usage refresh lifting an account without a 5-hour limit; a reset that names a time before a later rejection kept and said so, one after it lifting the hold, a reading made after that time kept, a time it cannot read refused |
| `internal/api/handlers/management/devyre_routing_config_test.go` | The routing blocks survive `/v8/management` config writes |
| `internal/api/handlers/management/devyre_routing_focus.go` | `GET`, `PUT` and `DELETE /v8/management/routing/focus`; `SetRoutingFocusStore`; `forgetRemovedFocus` for the observer |
| `internal/api/handlers/management/devyre_routing_focus_test.go` | Focus endpoints: lookups by ID and file name, replacing per provider, deletes by name and provider, every refusal, only existing credentials listed, the file written, and the observer forgetting removed credentials' focus |
| `internal/api/handlers/management/devyre_routing_readings.go` | `GET /v8/management/routing/quota-readings`, the focus included |
| `internal/api/handlers/management/devyre_routing_readings_test.go` | Readings endpoint golden JSON, each gated credential with its gate's end; a focused credential's rank and fields |
| `internal/api/handlers/management/devyre_routing_strategy_test.go` | `PUT /routing/strategy` accepts `expiring-first` and its aliases |
| `internal/api/handlers/management/devyre_tailnet_auth.go` | Keyless management access (`devyreTailnetAuthorize`, which `Middleware()` asks first) and `GET /v8/management/auth/session` |
| `internal/api/handlers/management/devyre_tailnet_auth_test.go` | Middleware, ban, `allow-remote` and session tests, a `/v8` config write round trip, and the debug decision lines as the log formatter renders them |
| `internal/api/handlers/management/devyre_usage_cache.go` | Usage cache inside `APICall` |
| `internal/api/handlers/management/devyre_usage_cache_test.go` | Usage cache tests: TTLs, single-flight, stale, backoff, bypass, query variants, writes |
| `internal/api/handlers/management/devyre_usage_recovery_test.go` | Through `APICall` and the poller: a fresh usage response lifts a rejected subscription, a cached, stale, partial or malformed one does not |
| `internal/auth/claude/devyre_redirect.go` | `LoopbackRedirectURI` (`http://localhost:<port>/callback`), `GenerateAuthURLWithRedirect`, `ExchangeCodeForTokensWithRedirect` |
| `internal/auth/claude/devyre_long_lived.go`, `devyre_long_lived_test.go` | Claude Code's long-lived token: `GenerateLongLivedAuthURL` (the scope `user:inference` alone), `ExchangeCodeForLongLivedToken` (a year asked for, no refresh token kept, the end its answer gives, setup-token's one profile lookup), `RevokeLongLivedToken` (RFC 7009 at `RevokeURL`) |
| `internal/auth/claude/devyre_redirect_test.go` | Only the redirect changes in the authorize URL; the exchange body carries the moved redirect |
| `internal/auth/codex/devyre_redirect.go` | `LoopbackRedirectURI` (`http://127.0.0.1:<port>/auth/callback`), `GenerateAuthURLWithRedirect` (upstream already has `ExchangeCodeForTokensWithRedirect`) |
| `internal/auth/codex/devyre_redirect_test.go` | Only the redirect changes in the authorize URL |
| `internal/auth/codex/devyre_earlier_files.go`, `devyre_earlier_files_test.go` | `FindEarlierCredentials`: a ChatGPT account's files under other names, by its address and its workspace for certain (the name's hash or the file's `account_id`), never by the address alone or the record's own file; `AccountHash`, the workspace's hash a sign-in's file name carries. The tests: each name and file that is the account's or not, and the record a sign-in makes wherever it keeps its account ID |
| `internal/client/codex/models/devyre_account_models.go` | `devyreWithAccountTemplates`: OpenAI's own entry as the client catalog's template for an account's model the catalog has none for |
| `internal/client/codex/models/devyre_account_models_test.go` | Through `BuildResponseForClient`: OpenAI's entry describes the account's model, the catalog's template wins for a model it has, and the cached templates are never written |
| `internal/claudeaccountmodels/claudeaccountmodels.go` | The models Anthropic offers each Claude account: the store by credential (`Set`, `Get`, `Retain`), a page of Anthropic's list (`ParsePage`, `Merge`), the registry's description of a learned model (`ModelInfo`: the catalog's when it knows it, else Anthropic's name, limits, image input and every effort level it reports, `EffortLevels`), and the `Learner` hook the request paths call (`Ensure`, `Resolve`) |
| `internal/claudeaccountmodels/claudeaccountmodels_test.go` | A page keeps only Claude models and its paging, pages merge by id, a model the catalog lacks is described by Anthropic's entry, every effort level it reports supported is the model's (one the router has no name for after the known ones, by name) and Claude Code's request at a new one passes as sent, the store reports changes and forgets removed credentials |
| `internal/runtime/executor/devyre_claude_long_lived.go`, `devyre_claude_long_lived_test.go` | A Claude refusal notes the token its request carried (`devyreNoteSentWith`, on every refusal's path, `devyreClaudeRefusal`), and an inference-only token's terms refusal is the account's (`claudeTermsRefusal`) |
| `internal/runtime/executor/devyre_claude_account_models.go` | `ClaudeExecutor.DevyreFetchAccountModels`: one page of `GET <base>/v1/models` with the credential's token (and the OAuth beta for a subscription), proxy and TLS client |
| `internal/runtime/executor/devyre_claude_account_models_test.go` | The request's path, paging and headers; a refusal reports its status without the body |
| `internal/codexaccountmodels/codexaccountmodels.go` | The models OpenAI offers each Codex account: the store by credential (`Set`, `Get`, `Retain`, `Templates`), OpenAI's catalog read (`ParseCatalog`), the registry's description of a learned model (`ModelInfo`: the catalog's when it knows it, else OpenAI's entry with its word on effort updates within a turn), Codex version order, and the `Learner` hook the request paths call (`Ensure`, `Resolve`) |
| `internal/codexaccountmodels/codexaccountmodels_test.go` | Catalog parsing (unnamed and repeated entries, refusals), a known model's catalog description and an unknown one's from OpenAI's entry (levels without `ultra`, effort updates only where the entry says `true`), a native Codex request on such a model passing as Codex sent it (`disabled`, the persistent level, and an effort update within the turn), change detection, retain, templates (complete entries only, the newest client version first), version order, the hook |
| `internal/antigravityaccountmodels/antigravityaccountmodels.go` | The models Google offers each Antigravity account: Google's answer (`Parse`: models, families, retired models, web-search ids), what an account serves (`Served`), the registry's description of a served model (`ModelInfo`: the catalog's when it knows the id, else Google's name, limits, input and thinking, a family's levels) and of a name (`RouteInfo`), the Gemini API names an account serves (`Routes`, `Route.Resolve`), the store by credential (`Set`, `Get`, `SetRoutes`, `Route`, `Retain`), and the `Learner` hook the request paths call (`Ensure`, `Resolve`) |
| `internal/antigravityaccountmodels/antigravityaccountmodels_test.go` | Against the fixture answers: parsing (64-bit counts as strings, refusals), what is served (no disabled, internal, skipped or retired id, partners' ids only the Antigravity catalog has), every name of a full and a free account and the id each level reaches (the nearest level, the default's fallbacks), display names without levels, names following the exclusions, stripped names sharing levels, suffixes without a dash, the catalog's and Google's descriptions, web search, change detection, retain, the hook |
| `internal/antigravityaccountmodels/testdata/fetch_available_models_full.json`, `fetch_available_models_free.json` | Google's answer for an account with Gemini 4 Neon and a free one without, written from the `FetchAvailableModelsResponse` definitions in Antigravity 1.5.14 |
| `internal/runtime/executor/devyre_antigravity_account_models.go` | `devyreAntigravityAccountModel`: a request for a Gemini API name the account serves goes to the id the account's names give for the request's level, its level becoming the variant's own when the variant serves another |
| `internal/runtime/executor/devyre_antigravity_account_models_test.go` | Through the executor against a stand-in for the Code Assist API: the upstream body's `model` is the variant for the level the body or a suffix names, the default without one, a retired model's replacement; ids and accounts without names pass unchanged, and the thinking config goes on as it was; a level the account's variants lack (Carbon at `XHIGH`, a Neon topping out at high) is answered by the nearest variant with its own level, in the body or the suffix, the held request unchanged, while a Google id at that level is still refused |
| `internal/thinking/devyre_requested_level.go` | `DevyreRequestedLevel`: the thinking level a request names, its suffix's or its body's in the source format; `DevyreSetRequestedLevel`: a copy of the body naming another level, or none |
| `internal/thinking/devyre_requested_level_test.go` | Gemini, the Antigravity envelope, OpenAI, Responses and Claude bodies, suffixes, budgets, `auto` and `none`; the rewrite keeps capitals, removes, leaves a body naming no level and never changes the request's own |
| `internal/authseal/authseal.go` | The auth files' key (`SetKey`), the sealed format (`Seal`, `Open`, the name as associated data), and the reads and writes every auth file goes through (`ReadFile`, `WriteFile`, `WriteJSON`) |
| `internal/authseal/replace.go`, `replace_windows.go`, `replace_darwin.go`, `replace_other.go`, `replace_unix.go` | The atomic replace: a temporary file beside the auth file, its creation time kept (Windows, macOS), the rename tried again while another process's handle holds the file (Windows), the folder synced after it (`syncDir`, but on Windows); the router's own reads open the file sharing its deletion (`openShared`), so they never hold the rename up |
| `internal/auth/tokenrefresh/tokenrefresh.go` | The one refresh policy of Claude's and ChatGPT's accounts (`Refresh`): one request at a time a token, at most two a provider, a 429 holding the provider's next refreshes until its Retry-After, a replay only after a 5xx, and a `Failure` whose `Kind` says what it means for the sign-in (see [A sign-in's life](#a-sign-ins-life)); a sign-in's end after a refresh (`EndAfterRefresh`, and `EndAfterAnswers` for one that kept none) |
| `internal/auth/claude/devyre_sign_in_end_test.go` | A sign-in keeps the end Claude's answer gives, a refresh the earlier one, an answer without one leaves it unknown |
| `internal/auth/tokenrefresh/tokenrefresh_test.go` | Each answer Claude Code 2.1.332 and Codex 0.162.1 name, and what it means; a caller giving up before sending fails no other caller of its token; a request that never left told from one whose answer was lost, through a real listener; an unreadable 200 never replayed; a 429's hold on its provider alone; Retry-After's forms and bounds, a number too large for a duration the hour and a date already past none said; one past the hour cut to it and never said as the provider's time, the hour exactly said; half an hour's Retry-After holding every refresh of the provider for half an hour, as the provider said; a 429 without one holding a minute, doubling, started again by a refresh that works, never said as the provider's; the last try before an access token ends going through the hold; the end of a sign-in an answer gives; one request a token and two a provider; a refresh that outlives its caller |
| `internal/authseal/migrate.go` | `SealDir`: the plaintext auth files sealed at start, the rest left as they are |
| `internal/authseal/authseal_test.go`, `migrate_test.go`, `replace_windows_test.go`, `replace_darwin_test.go`, `replace_other_test.go`, `replace_unix_test.go` | Round trips and every refusal (another key, another name, a changed byte, malformed, no key); plaintext read with and without a key; the mode, no temporary file left, the creation time kept, the rename while another reader holds the file, and while the router's own does (never waiting), writes through a link, the encoder's bytes; the migration: what it seals and what it leaves, run twice, creation times, without a key |
| `internal/cmd/devyre_auth_seal.go` | `ReadStdinAuthFilesKey`: the key line on the shared stdin reader |
| `internal/cmd/devyre_auth_seal_test.go` | The key line (CRLF, last line, empty, short, padded, standard base64, not base64, over-long; no error shows the line), and the password, the key and a shutdown line written at once |
| `internal/cmd/devyre_lifeline.go` | The stdin lifeline: `SetStdinLifeline`, the shutdown line, the run context that ends with stdin, the password line (`ReadStdinPassword`, its reader shared with the key line) on the same buffered reader, and the listening line |
| `internal/cmd/devyre_lifeline_test.go` | Line parsing (EOF, `shutdown`, CRLF, unknown and over-long lines, read errors), the password line (CRLF, last line, empty, blank, over-long, a shutdown line buffered behind it), the listening lines, and `StartService` in process: the listening line, `/keep-alive` with the local password and with a challenge, then a graceful stop on a shutdown line and on EOF; a taken port reported and `StartService` returning |
| `internal/config/devyre_claude_code_test.go` | `claude-code.mcp-alias-secret`: its tags, both layouts, kept by saves, never invented, never in the config's JSON view |
| `internal/config/devyre_deploy_template_test.go` | Loads the deploy template through the real config loader and checks the typed routing values; pins the `tailnet-auth` block and the keys `tailnet-trust.ps1` writes |
| `internal/config/devyre_routing.go` | `routing.expiring-first` and `routing.quota-observation` config, `SessionAffinityPersistEnabled` |
| `internal/config/devyre_routing_test.go` | Routing config defaults, clamping, aliases and save round trips, `session-affinity-persist` included |
| `internal/config/devyre_tailnet_auth.go` | `management.tailnet-auth` settings (`TailnetAuthConfig`); every setting defaults to off |
| `internal/config/devyre_tailnet_auth_test.go` | `tailnet-auth` defaults, both layouts, v8 validation, save round trips, the `config.example.yaml` block and the typed deploy-template check |
| `internal/managementasset/devyre_panel.go` | `Panel()` (the embedded panel, its version and sha256), `PanelOverridePath()`, and the stand-ins that keep upstream's updater and downloader from running |
| `internal/managementasset/devyre_panel_embed.go` | Embeds `devyre_panel/management.html` and `panel.json` in the default build |
| `internal/managementasset/devyre_panel_nopanel.go` | The `devyre_nopanel` build: no panel bytes |
| `internal/managementasset/devyre_panel/.gitattributes` | Keeps `management.html` byte for byte (`binary`) and `panel.json` in LF on every checkout |
| `internal/managementasset/devyre_panel/management.html` | The embedded panel: the panel fork's release asset |
| `internal/managementasset/devyre_panel/panel.json` | Its version, source and sha256, written by `update-panel.ps1` |
| `internal/managementasset/devyre_panel_test.go` | The record matches the file, the embedded bytes are the file, `devyre_nopanel` embeds nothing (`go list`), and neither the updater nor the downloader makes a request, writes a file or starts a goroutine |
| `internal/managementasset/devyre_updater_test.go` | Pins upstream's dormant download source to the panel fork, never the stock panel |
| `internal/quotareading/claude.go` | Claude header and usage-body parsers; the shared windows a usage body reports the account does not have (`ClaudeUsageUnlimited`) |
| `internal/quotareading/claude_test.go` | Claude parser tests |
| `internal/quotareading/codex.go` | Codex header and usage-body parsers; whether a usage body shows the account at none of its limits (`CodexUsageHasRoom`) |
| `internal/quotareading/codex_test.go` | Codex parser tests |
| `internal/quotareading/contract_test.go` | Pins the package API the selector, cache and poller use |
| `internal/quotareading/devyre_claude_allowance.go` | `ClaudeAllowanceFamily`: the model family whose own weekly allowance a Claude representative claim names (`seven_day_overage_included` Fable's, `seven_day_opus`, `seven_day_sonnet`) |
| `internal/quotareading/devyre_reset_test.go` | `Store.Reset`: what was read before a quota started over is gone and stays out, later readings count, the reset goes with its credential; `ClaudeUsageUnlimited` |
| `internal/quotareading/devyre_gate_hold.go` | A window that gated its credential holds it until a newer reading of it clears the gate by `GateHoldMargin`, or its period resets (`Store.Held`, `Window.Held`): "A gated window holds until it clears" |
| `internal/quotareading/devyre_gate_hold_test.go` | The flip from two sources' readings (a reply's fraction at the gate, the usage body's percent a point under it) without the hold, and none with it; a newer reading clear of the margin, the window's reset and a cooldown reset letting go; holds kept per window |
| `internal/quotareading/evaluate.go` | Gating and urgency (`Evaluate`, which gates a held window as one exhausted), headroom (`EvaluateHeadroom`) |
| `internal/quotareading/evaluate_test.go` | Gating, ranking and headroom tests |
| `internal/quotareading/helpers_test.go` | Shared test helpers |
| `internal/quotareading/parse.go` | Shared parsing, `FromUsageBody` and `UsageSnapshot` |
| `internal/quotareading/parse_test.go` | Parsing tests |
| `internal/quotareading/reading.go` | Readings model: `Window`, `Kind`, `Reading`; `SourcePassed`, a reading another computer took |
| `internal/quotareading/store.go` | Readings store: `Put`, `Replace`, `Reset` (which lets go of the windows' holds too), `Effective` |
| `internal/quotareading/store_test.go` | Store tests |
| `internal/registry/devyre_catalog_retry.go` | `devyreRefreshLoop`: the remote model catalogs' download at start and then every interval, a failed one tried again after a minute, doubling up to the interval (`devyreCatalogRetry`) |
| `internal/registry/devyre_catalog_retry_test.go` | The backoff's waits; the loop with a timer the test fires: a failed start retried in a minute, doubled, the interval after a success, the backoff starting over, the loop ending with its context |
| `internal/registry/devyre_codex_client_model.go` | `ValidateCodexClientModel`: one Codex client catalog entry checked as the catalog checks each of its entries |
| `internal/routingfocus/store.go` | The focus store: one focus per provider, `Set`, `ClearProvider`, `ClearAuth`, `Retain`, `Focused`, `List`, the lock-free `Empty`, and the atomically written `routing-focus.devyre` file |
| `internal/routingfocus/store_test.go` | Replacing per provider, clearing, retaining, ends inert and pruned, the file's exact contents and mode, invalid files, memory only, failed writes, concurrent use |
| `internal/runtime/executor/devyre_claude_continuity_test.go` | Through the executor: a conversation begun before midnight keeps its date, and its first message upstream byte for byte, through a restart after midnight with the continuity file, and takes the new date without it |
| `internal/runtime/executor/devyre_claude_mcp_alias.go` | `devyreClaudeMCPAliasSecret`: the configured secret behind a cloaked request's tool names |
| `internal/runtime/executor/devyre_claude_mcp_alias_test.go` | The configured secret in place of the caller's key, unset or blank falling back to it; through the executor, the tools' names upstream, in the tool list and in the history's tool calls, the same for two caller keys with the secret and new for each key without it |
| `internal/runtime/executor/devyre_codex_account_models.go` | `DevyreFetchAccountModels` on the Codex and auto executors: `GET <base>/models?client_version=` as Codex asks it, with the credential's token, identity headers, proxy and TLS client; the body of a 200 answer, never an error body |
| `internal/runtime/executor/devyre_codex_account_models_test.go` | Against a stand-in: the path, version, token, account and identity headers through the auto executor; a refusal names its status without echoing the body; no token, no credential |
| `internal/runtime/executor/devyre_codex_interrupt.go` | `devyreCodexResponses`: which response runs on a session's upstream socket, from its `response.created` to its terminal event as the session's upstream reader reads them; `DevyreInterruptResponse`, which writes a `response.interrupt` to that socket only while its response runs there; the duplex's `devyreDuplexInterrupt`; and `devyreInterruptedEnd`, an interrupted response's end without output |
| `internal/runtime/executor/devyre_codex_interrupt_test.go` | Against a scripted upstream: the frame forwarded byte for byte and the socket kept for the next request after a zero-output interrupted end; nothing written for a response that ended, an unknown one or a missing session, with the local answers; the disabled-credential refusal; only the router's own interrupt exempting an empty end, and the bounded history; and in the duplex, the interrupt from its input and from the reader path, the duplex settling and taking the next create |
| `internal/runtime/executor/devyre_codex_deadline.go` | A ping during a running response and the start of a request begin the wait for a Codex socket's next frame anew (`extendCodexWebsocketReadDeadline`, `devyreHeardFrom`) |
| `internal/runtime/executor/devyre_codex_deadline_test.go` | Over real sockets: a ping keeps a running response's socket and not an idle one's; a reused socket waits its whole time for the first event |
| `internal/runtime/executor/devyre_truncated_stream.go` | `devyreTruncatedStreamErr`: a custom provider's stream that closed early, told to the client, its key not held for it |
| `internal/runtime/executor/devyre_truncated_stream_test.go` | A Claude client is told of a stream closed mid-answer; one with a `finish_reason` and no `[DONE]` ends its turn |
| `internal/translator/openai/openai/responses/devyre_typed_content.go` | `contentPieces`: a Chat Completions reply's content sent as typed parts, read as thinking and text |
| `internal/translator/openai/openai/responses/devyre_tool_images.go` | `relayToolImages`: the images of tool messages in a user message after them |
| `internal/translator/openai/openai/responses/devyre_stream_test.go` | Tool calls without an index stay apart, an early `finish_reason` waits for a call's arguments, typed parts are thinking and text |
| `internal/runtime/executor/helps/devyre_claude_continuity.go` | `ClaudeContinuityPersistence`: each cloaked Claude conversation's continuity (its pinned date, previous message and request, prompt id) in `claude-continuity.json`, loaded at start and saved when it changed, at most every 30 seconds, and on close |
| `internal/runtime/executor/helps/devyre_claude_continuity_test.go` | With a fake timer: save and restore (the first day kept on a later one, the new process's commits applied), no timer while nothing changed, the flush on close, expired, malformed and repeated entries, corrupt and foreign files, live conversations kept, the capacity bound, the atomic replace, one persistence attached at a time |
| `internal/runtime/executor/helps/devyre_claude_model_allowance.go` | `devyreModelAllowanceRejection`: a 429 whose claim names a model's own weekly allowance, with neither shared window reported at its limit, holds that model alone ([A model's own allowance holds that model alone](#a-models-own-allowance-holds-that-model-alone)) |
| `internal/runtime/executor/helps/devyre_claude_model_allowance_test.go` | Fable, Opus and Sonnet claims with the shared windows unreported, allowed or at half read as the model's own; a shared window reported full, unreadable or in an unknown status, and the shared limits' own claims, read as the credential's; no credential deadline for a model's own |
| `internal/tailnetauth/decide.go` | The trust decision: `Decide`, a pure function of the policy and the request (the request carries the OS lookup of its peer's user, asked only when a local decision depends on it) |
| `internal/tailnetauth/decide_test.go` | Table tests for every rule of the decision, local trust bound to a direct peer of the server's own user |
| `internal/tailnetauth/peer.go` | `PeerRunsAsThisUser`: whether the process at the other end of a loopback connection runs as the server's OS user; the `/proc/net/tcp` parser |
| `internal/tailnetauth/peer_windows.go` | The Windows lookup: the TCP table's owning process (`GetExtendedTcpTable`), then its token's user |
| `internal/tailnetauth/peer_linux.go` | The Linux lookup: the socket's uid in `/proc/net/tcp` and `/proc/net/tcp6` |
| `internal/tailnetauth/peer_other.go` | Other systems: no answer (`errors.ErrUnsupported`), so nothing is local there |
| `internal/tailnetauth/peer_test.go` | `/proc/net/tcp` lines (IPv4, IPv6, mapped, either byte order), a real loopback connection from this process (IPv4 and IPv6), and `FromHTTP` over a real server |
| `internal/tailnetauth/peer_windows_test.go` | A process the server may not open is not its user's |
| `internal/watcher/devyre_auth_seal.go` | `devyreAuthFileExists`, which the remove debounce asks |
| `internal/watcher/devyre_auth_seal_test.go` | A sealed file loaded from its plaintext and hashed by it, a changed one and one without the key not loaded; a remove right after a replace; through real file events, sealed files added, changed and removed |
| `internal/watcher/devyre_event_words_test.go` | A token file saved by an atomic replace, its remove or rename looked at with the file there, logged as replaced; one really removed logged as removed |
| `internal/watcher/devyre_config_dir.go` | `devyreWatchConfigDir`: on Linux and Windows the config file's folder is watched beside the file, which a rename over it takes away |
| `internal/watcher/devyre_config_dir_test.go` | A config file replaced by a rename three times in a row is read each time |
| `internal/watcher/diff/devyre_config_diff_test.go` | A reload's change to `claude-code.mcp-alias-secret` reported as created, updated or deleted, never with its value, and an unchanged one not at all |
| `sdk/api/handlers/devyre_unroutable_model.go` | `UnroutableModelError`: the router's own "unknown provider for model" answer as a type of its own, `IsUnroutableModel`; `ModelsNotKnownYetError` (503 `models_not_known_yet`, Retry-After) for a model no credential serves while one is pending, `ModelsPending`, the lists' `X-Models-Known` header ("When the accounts' models are known") |
| `internal/runtime/executor/devyre_model_list_refused.go`, `sdk/cliproxy/devyre_models_pending.go` | `DevyreModelListRefused`: an account's model lookup its provider refused with a status and the API's words (its error's code and message, `Words`, `ListWords`: never the rest of the body), `Definitive` for a 4xx but 401, 403, 408 or 429, which the learners count as an answer with no models of its own, and `SignInRefused` (401, 403), an answer once it is known not to be passing (`devyreDefinitiveRefusal`, one rule for both learners: reads held, an inference-only scope, a request through it worked in this launch, a sign-in that ended, or every lookup refused from the first across the backstop; `devyreJudgeLookup`, `devyreRefusedLookups`); `devyreStartAccountModels`, the learners started and the start's hold on every model lifted ("When the accounts' models are known") |
| `sdk/cliproxy/devyre_models_start_test.go` | A slow start keeps a Claude model pending from the port's opening until its account answers; the learners' start lifts the hold |
| `sdk/api/handlers/devyre_fresh_model_list.go` | `ListAskedFresh`: whether a model list request asks for the accounts' models as their providers list them now (`Cache-Control: no-cache`, or `Pragma: no-cache`), as Anvil asks as its model menu opens ("Codex account models", "When it asks") |
| `sdk/api/handlers/devyre_fresh_model_list_test.go`, `sdk/api/handlers/openai/devyre_fresh_model_list_test.go`, `sdk/api/handlers/claude/devyre_fresh_model_list_test.go` | The directive read among others, in any case, from either header, and not from a look-alike; a Codex client's list and a Claude client's asked fresh go to the learner's `Refresh`, any other to its `Ensure` |
| `sdk/api/handlers/devyre_unroutable_model_test.go` | The answer is typed, wrapped or not, an upstream's look-alike body is not it; a model nobody serves is routed once the Codex accounts were asked, and a known model never waits on them |
| `sdk/api/handlers/devyre_antigravity_account_models_test.go` | A name nobody serves is routed once the Antigravity accounts were asked, and a known one never waits on them |
| `sdk/api/handlers/gemini/devyre_antigravity_account_models_test.go` | `GET /v1beta/models` asks the Antigravity accounts before it answers |
| `sdk/api/handlers/openai/devyre_unroutable_model_test.go` | The websocket exposes the router's own answer and keeps an upstream's `model_not_found` silent; over the real socket, a model nobody serves gets an `error` event, not a closed socket |
| `sdk/api/handlers/openai/devyre_responses_socket.go` | `devyreStartSocketReader`: the one reader of a Responses websocket client, in both modes; it hands each `response.interrupt` to `devyreInterruptResponse`, queues every other frame, and cancels the request with the read error when the client leaves |
| `sdk/api/handlers/openai/devyre_responses_socket_test.go` | The real handler, auth manager and Codex executor against a scripted upstream websocket (the harness the interrupt tests share); a client that closes its socket mid-response closes the upstream socket, in both modes |
| `sdk/api/handlers/openai/devyre_responses_close.go` | `closeForSilentUpstreamError`: an upstream failure the client is not shown ends its socket with a close frame (1013 for a 429 or a 503, else 1011) naming the upstream's status and error code alone, never a bare close; `isUpstreamCapacityError`: a 429 "at capacity" that is no account's usage limit, shown to the client as the upstream said it |
| `sdk/api/handlers/openai/devyre_responses_close_test.go` | The close frame's code and reason for a capacity, a credential and a transport failure, with nothing of their messages or addresses |
| `sdk/api/handlers/openai/devyre_usage_limit.go` | `asUsageLimitRefusal`: the router's model cooldown, its hold longer than `longestWaitedHold` (two minutes), as OpenAI's `usage_limit_reached` with `resets_at`; `OpenAIResponsesAPIHandler.WriteErrorResponse` sends it over HTTP, compaction's requests included; `isLastUsageLimit`: whether an upstream's `usage_limit_reached` is told to a websocket client, as no other credential serves the model |
| `sdk/api/handlers/openai/devyre_usage_limit_test.go` | The exact body for a 61-hour hold and the two-minute edge; through the real handler and auth manager, a long hold over HTTP (streaming, whole, compaction) and over the websocket, a short hold as it was over both, and a request pinned to one credential closed unsaid, then told once it reconnects |
| `sdk/api/handlers/openai/devyre_socket_limit_test.go` | Through the real handler, auth manager and Codex executor, over scripted ChatGPT websockets: the one account's limit is told in OpenAI's words on the first request (with and without steering) and in the middle of a session, and the account is held from there, not asked again; beside an account that serves, the socket closes unsaid and the reconnect is served by that one |
| `sdk/api/handlers/claude/devyre_usage_limit_test.go` | The same long hold in Claude's form, byte for byte the `rate_limit_error` it was |
| `sdk/api/handlers/openai/devyre_responses_interrupt.go` | `devyreInterruptResponse`: the interrupt through the Codex executor, or answered locally, never with an error; the connection's live credential check |
| `sdk/api/handlers/openai/devyre_responses_interrupt_test.go` | In both modes: what Codex does on a steer (the interrupt unchanged on the upstream socket, its zero-output end passed through, the next create on the same socket, no error); interrupts before any response, after one ended and for an unknown id, answered without reaching upstream; the disabled-credential refusal |
| `sdk/auth/devyre_filestore_seal_test.go` | The store with a key: a sign-in's file and a refresh's written sealed and listed back, an unchanged save not written, another key's file replaced by a save, nothing sealed listed without the key |
| `sdk/auth/devyre_earlier_files.go`, `devyre_earlier_files_test.go` | `TakeEarlierFiles` and `RemoveEarlierFiles`, the one step both saves of a sign-in take for the account's files under other names, by provider (`earlierFilesFinders`). The tests, through `Manager.Login` with the record the CLI and the device flow make: the account's files under its earlier plan and a legacy name replaced, their settings taken newest first and no token; another workspace and another address kept; its own file kept; a removal that fails failing the sign-in, the new file saved; nothing removed when nothing was saved |
| `sdk/cliproxy/auth/devyre_codex_recovery_test.go` | ChatGPT recovery lifts the credential-wide usage-limit block for every model, several models rejected together in either order, and a model-scoped usage limit; it needs new evidence and a response with room, keeps a per-minute rate limit, a model at capacity and a rejection that raced the usage call, and each provider's response lifts its own holds alone |
| `sdk/cliproxy/auth/devyre_refresh_refused.go` | The run of the token endpoint's refusals of a credential's refreshes that said the same, each a 4xx that names no end (`MetadataRefreshRefused`, `RefreshRefusal`, `RefreshRefusedOf`, `noteRefreshRefusal`), kept in its token file and listed (`sign_in.refresh_refused`), so a supervising app offers a new sign-in once it lasts (see [A refresh that failed in passing](#a-refresh-that-failed-in-passing)) |
| `sdk/cliproxy/auth/devyre_sign_in.go` | A sign-in's life: its end in the token file (`MetadataSignInEndsAt`, `SignInEndsAt`, `NoteSignInEnd`, learned from two answers that agree through `MetadataSignInEndAnswered`), how it stands (`SignInStatusOf`: fine, retrying or ended), the ended mark the token file keeps (`MetadataSignInEnded`, with its `cause`), what the same tokens read again keep of it (`devyreKeepSignInState`), and how it is listed and decided on while the API refuses its access token (`SignInListedStatusOf`, `devyreAPIRefusalHold`, `apiRefusals`); the moments a refresh goes by whatever holds it, its access token's end and a lost answer's while, which a 429's hold and the journal's read alike (`refreshEnds`) |
| `sdk/cliproxy/auth/devyre_account_hold.go`, `devyre_account_hold_try.go`, `devyre_account_hold_test.go` | A Claude account refused whatever it is asked, for its terms or its organization (`accountRefusalOf`), held whole (`devyreHoldAccount`) until a request on it works (`devyreReleaseHold`), and at each hold's end the router's own question whether it is refused still (`devyreTryHold`) |
| `sdk/cliproxy/auth/devyre_ask.go` | The one request the router sends of its own with a Claude sign-in (`devyreAsk`): one token, on the models `devyreAskModels` names, through its executor, marked as any request's with its headers |
| `sdk/cliproxy/auth/devyre_first_reading.go`, `devyre_first_reading_test.go` | The first reading of an inference-only account no request reached (`DevyreAskReading`) |
| `sdk/cliproxy/auth/devyre_carry.go` | A carried long-lived token's name among the computers (`LongLivedMadeAt`, `CarriedIn`), and what another computer found of it told the manager (`DevyreEndCarried`, `DevyreHoldTermsFrom`) |
| `sdk/cliproxy/auth/devyre_long_lived.go`, `devyre_long_lived_test.go` | A long-lived token: `LongLived`, a Claude credential that `SetupTokenMarked` (its mark, `setup_token`, or a scope without the profile; the executor's reading too), `keepsSignIn` (its 401 a passing refusal), `longLivedEnd` (ended past its end), and the API's words that end it (`devyreLongLivedRefusal`, `devyreEndLongLivedSignIn`) |
| `sdk/cliproxy/auth/devyre_refresh_journal.go` | The journal of the refreshes whose answer has not reached the token file (`.devyre-refreshes`, `SetRefreshJournal`, sealed with the auth files): what an ended sign-in's `cause` `answer_lost` is told by, a lost answer's token tried again at the start within its while (`restoreLostAnswers`, from the entry's `sent`), and the answers whose save never landed, put back at the next start; a refresh whose entry cannot be written held while its access token has time, never past a lost answer's while (`refreshEnds`), listed as a save that keeps failing, sent unjournaled at its last moment or once a request had its access token refused (`journalBeforeSend`), said no more once the journal writes again (its next try, or a save of the credential that lands and finds it writable: `journalSavedBeside`) or the credential is signed in again or removed (`journalHeldOf`) |
| `sdk/cliproxy/auth/devyre_refresh_journal_hold_test.go` | A refresh due on a full disk not sent, listed with the full disk, tried again a second on doubling, sent once the journal can be written; its tries never past its last moment, where it goes unjournaled and the log says so, as with an access token run out; held, no answer that spends a read's renewal (round 16 of Anvil's convenience audit, A3); a request's 401 sending it unjournaled at once, a read's renewal held; said no more once a save lands with the journal writable, the credential is signed in again (its save landing while the journal still fails) or removed (the round's review); a journal denied while the token file's saves land: said, since its first try, until the journal writes (the re-review); a lost answer's token held no later than its while's last moment, sent unjournaled there (round 17, A3's review) |
| `sdk/cliproxy/auth/devyre_sign_in_test.go` | A refresh keeps the earlier end and learns none it had not kept; a new sign-in takes nothing of the old one's end |
| `internal/logging/devyre_redact.go`, `devyre_redact_test.go` | The log's redaction ("The log names no address"): `NameCredential`, `CredentialGone`, `Redact`, `AddressesIn`; tested for each form of a name (a Windows path quoted and with forward slashes, a lower-cased ID, URL-escaped), a shared address naming neither, a credential gone keeping its label until 256 others went, a bare word, a short name and a module's version left as they are |
| `internal/logging/devyre_sent_with.go` | Which token the last upstream request of a client request carried: `NoteSentWith`, `TakeSentWith`, kept in its response holder (`requestmeta.go` has the field) |
| `sdk/cliproxy/auth/devyre_log_names.go`, `devyre_log_names_test.go` | The conductor's names of a credential for the log (`nameInLog`, `unnameInLog`, `logNamesOf`); tested by logging every shape of line the attack on round 5 of Anvil's convenience audit found naming a token file (the watcher's, the persist failures run for real with the path in their wrapped error, the session affinity's at debug and info, the conductor's and quota's run as written, the account models', the routing focus', service_auth's, the management auth files', the sealing's, a URL-escaped name) for three credentials named as Claude and Codex name them: no line names an address, each names its label, and a removed one's line keeps it; and an address no credential names (a deleted file's, a new sign-in's, a URL's) marked |
| `sdk/cliproxy/auth/devyre_refresh_outcome.go` | What a failed refresh does (`applyRefreshFailure`): a sign-in the provider ended, never refreshed again and written to the token file, or one retrying by why it failed (`passingRefreshBackoff`); each change logged at info (`logSignInChange`) |
| `sdk/cliproxy/auth/devyre_refresh_hold_test.go` | Three accounts due at once, answered `429 Retry-After: 1800`, none asking again for half an hour, each retrying and serving; an account whose access token ends within the hold tried once before it ends, through the hold, retrying after a 429 there, never ended; a 429's wait as told or a minute doubling, within an hour; the next try before the access token ends (round 16 of Anvil's convenience audit, A2); a lost answer's token tried again within its while after a 429 of an hour, through the hold (round 17, A3's review) |
| `sdk/cliproxy/auth/devyre_refresh_outcome_test.go` | Claude's time limit ends the sign-in at once and for a restart too; an ended sign-in serves while its access token runs, and a request's 401 sends nothing; passing failures retried in 10, 20, 40 s, 5 min or a 429's wait (the count kept across the file read again), retrying since the first, a refresh not sent changing nothing, fine again after a refresh that works; the same tokens read again keep it, a new sign-in is a new chance; every change logged; a wake holds due refreshes |
| `sdk/cliproxy/auth/devyre_refresh_save.go` | Where a refresh's tokens go (`rebaseRefreshedAuth`: to a credential registered again that still holds the spent token, never over a new sign-in's), and the work after the save (`followRefresh`) |
| `sdk/cliproxy/auth/devyre_refresh_save_test.go` | The rotated tokens on disk before the profile lookup; saved when the caller went away; carried onto a credential registered again; never over a new sign-in |
| `internal/runtime/executor/devyre_claude_after_refresh_test.go` | Claude's profile looked up after the refresh with the new token, only a change coming back, a failed lookup erasing nothing |
| `sdk/cliproxy/auth/devyre_read_refusal.go` | A read the API refused (a 401 on a live token) renews it once, once a hold of reads: again only after a read works, a renewal that failed in passing spending nothing (`RenewForRead`, `readRenewalSpent`, `readRenewalAnswered`); a 401 again holds its reads, never its requests, 2 minutes doubling to an hour (`NoteReadRefused`, `ReadHold`, `ReadsHeld`); a read that works frees them (`NoteReadAnswered`): "A read the API refuses" |
| `sdk/cliproxy/auth/devyre_read_refusal_test.go` | A read renewed once and made again; refused again, its reads held and doubling to an hour, nothing listed, routing untouched, no new renewal in that hold of reads, days on included, and one more once a read worked; a renewal that failed in passing (a 5xx, a 429, no answer) spending nothing, one the token endpoint answered spending it; a read that works frees them and leaves a request's refusal standing, saying the token works after it (`ReadWorksAt`); a renewal the token endpoint refuses ends it; a token that ran out and an API key's 401 change nothing |
| `internal/api/handlers/management/devyre_read_refusal.go` | `api-call`'s and the idle poll's reads through `devyreReadAnswer`; a held read answered at once (`devyreReadHeld`); what is kept of a refusal's body, its code and message (`logging.RefusalWords`, `internal/logging/devyre_refusal_words.go`, which the model lookups keep too) |
| `internal/api/handlers/management/devyre_read_refusal_test.go` | `api-call` against a stand-in chatgpt.com: renewed once and asked again, refused again and its reads held (the next answered at once, nothing asked), a refused renewal ending the sign-in |
| `sdk/cliproxy/devyre_lookup_refusal.go` | The model learners' lookups through `devyreLookUp`: none while the credential's reads are held (`devyreReadsHeld`); a 401 renews once and looks again; a lookup refused again holds the reads with the API's words (`devyreListWords`), one that works frees them |
| `sdk/cliproxy/devyre_lookup_refusal_test.go` | A lookup renewed once and made again; refused again and listed reconnecting; one made while its reads are held asks nothing; the Codex and Claude learners' lookups of a refused token say its hold once, ask nothing until it ends and count it answered, Claude's sending a model no list names to it on trial; an inference-only Claude token's refused list is its answer at once; a catalog refused in the API's words holding the reads in them and saying them, no account id of its body anywhere (round 16 of Anvil's convenience audit, A6, A9) |
| `sdk/cliproxy/auth/devyre_save_retry.go` | A failed save tried again until one lands (`devyreNoteSave`), and once more at shutdown (`FlushPendingSaves`); the save watermark as the last write that landed (`admits`, `landed`); the refresh tokens spent here, and a file holding one kept from putting it back (`keepUnspentTokens`) |
| `sdk/cliproxy/auth/devyre_save_retry_test.go` | A refresh's failed save tried until it lands, logged when it does; a shutdown's last try; the watermark against the watcher's skipped saves and a new sign-in; a file with a spent token |
| `sdk/cliproxy/devyre_settle.go` | `devyreSettleCredentials`, `devyreFlushCredentials`: as the service stops, the refreshes in flight waited for and the unsaved credentials flushed; `devyreHoldAuthDir`, `devyreReleaseAuthDir`: the auth folder held while it runs |
| `sdk/cliproxy/devyre_settle_test.go` | A second router on one auth folder waits for the first and does not start beside it; a folder that takes no lock runs without one |
| `internal/authdir/authdir.go`, `authdir_unix.go`, `authdir_windows.go` | The hold on an auth folder (`Acquire`): an exclusive lock on `.router.lock` in it (flock, `LockFileEx`), waited for a while; `ErrHeld`, and `ErrUnsupported` where the filesystem takes no lock |
| `internal/authdir/authdir_test.go`, `authdir_unix_test.go`, `authdir_windows_test.go` | One hold at a time; a second waits, gives up after its wait, and gets it once the first lets go; a filesystem without locks said so |
| `sdk/cliproxy/auth/devyre_drain.go` | The refreshes in flight, by credential, and a shutdown's bounded wait for them (`DrainRefreshes`, `RefreshDrainWait`); before a planned stop, no refresh starts and the wait is a refresh's own limit (`PlanStop`, `PlannedRefreshDrainWait`, `DrainWait`) |
| `sdk/cliproxy/auth/devyre_drain_test.go` | A shutdown waits for a loop refresh on the wire and saves its answer; the wait is bounded and names what it leaves |
| `sdk/cliproxy/auth/devyre_refresh_spread.go` | Each credential's stable offset into its provider's lead (`refreshSpread`, `spreadLead`) |
| `sdk/cliproxy/auth/devyre_refresh_spread_test.go` | Seven accounts refreshed in one second come due apart, each within the first half of its lead, stably; the offset stays under half the lead |
| `sdk/cliproxy/auth/devyre_wake.go` | After a wake (a pass of the refresh loop far later than its timer allows, by either clock), due refreshes wait for the network: until the network probe answers (`SetNetworkProbe`), 20 s at most; the ways out of the credentials the loop renews (`RefreshRoutes`: not disabled, not an API key, not an ended sign-in) |
| `sdk/cliproxy/devyre_network.go`, `devyre_network_test.go` | The probe: a TCP connection to the token endpoint of each provider with a credential the loop renews, or to the proxy its refreshes go through (its own, else the configured one), worked out at each look; nothing with no such credential; tested for each way out and against a refused and an answering address |
| `sdk/cliproxy/auth/devyre_focus.go` | `devyreFocusTakesOver`: whether session affinity gives a bound session up to a usable focus |
| `sdk/cliproxy/auth/devyre_focus_test.go` | The focus in the selector (urgency, 5h, 7d and model-scoped gates, tiers, other providers, ends, rotation, the `focus` log reason) and under session affinity (explicit sessions, the fallback key, LCP, the log line, through the manager) |
| `sdk/cliproxy/auth/devyre_limit_refusal.go` | `devyreLimitSummary`: a request no credential can take, while each one that takes it again in time is held for a limit, is refused as that limit (the model cooldown, ending as the first hold does) whatever keeps the others out until someone acts, a refused sign-in among it (`devyreSignedOut`); beside credentials reconnecting it is refused as passing (`accountsReconnectingError`, 503 `accounts_reconnecting`, Retry-After at the first try: `devyreReconnecting`, `devyreRefusal`); `DevyreModelCooldownLeft`: how long the hold behind a model cooldown lasts; `devyreLimitOverSignIn`: a request whose last try met a refused sign-in while the rest are so held ends as that refusal too |
| `sdk/cliproxy/auth/devyre_limit_refusal_test.go` | A credential signed out (with no retry, or tried again in 30 minutes after a 401 or an invalid grant) and a turned-off one beside one held for the model's limit give the model cooldown with that hold's end, through the conductor's selection, the scheduler and the mixed scheduler; one failing for a moment beside it keeps the 503; every credential signed out keeps the terminal refusal; a request whose last try met a refused sign-in ends as the limit, and as the limit's own refusal when that came last; every account out of a token, beside signed-out, turned-off and held ones, refused as reconnecting at the first try or hold's end through every way of picking, never beside a transient failure nor for an ended sign-in, and in place of a refused sign-in that met the last try |
| `sdk/cliproxy/auth/devyre_socket_limit.go` | `DevyreUsageLimitReached`: an error is ChatGPT's refusal for the account's usage limit; `devyreSocketMetLimit`: it was met on the upstream websocket a client's websocket runs on, which ends the request; `DevyreAnotherServes`: whether a credential other than the refused one could take a request for the model now |
| `sdk/cliproxy/auth/devyre_socket_limit_test.go` | `DevyreAnotherServes` beside nobody, a credential that serves, one without the model, another provider's, one turned off, at its limit, signed out and reconnecting |
| `sdk/cliproxy/auth/devyre_model_allowance_recovery_test.go` | A credential-wide hold a Fable-only rejection set, as 2026-11-16's were, lifted by a usage reading with room in both shared windows: every other model served, Fable held while its own window is spent; kept with a shared window spent and for a rejection no window explains; `back in use` said only once the credential is |
| `sdk/cliproxy/auth/devyre_placement.go` | What `SessionAffinitySelector` tells its fallback about a pick (new placement or failover, the credential left, the active bindings), the bindings a credential failure suspended, whether a subagent joins its parent's credential, and `CarrySessionBindings` for a rebuilt selector |
| `sdk/cliproxy/auth/devyre_placement_test.go` | Stay power and its pools, a herd of failovers spreading over the credentials, the 429 retry through the conductor as a failover, released and removed bindings, forks and non-fork subagents, a failover that goes to a usable focus, the bounded suspended bindings, the active binding count |
| `sdk/cliproxy/auth/devyre_priority.go` | Exports the selectors' priority and availability rules, and the expiring-first view of a credential and the placement order, for the readings endpoint |
| `sdk/cliproxy/auth/devyre_quota_log.go` | The log's quota lines: `devyreLogQuotaHold` (a rejection that holds a credential or a model back: on which windows, until when), `DevyreLogQuotaLifted` (the credential takes requests again, by a usage reading or a reset), `devyreLogModelsLifted` (some models' own holds ended while a credential-wide block still holds it) and `devyreLogQuotaKept` (why a fresh usage reading or a reset left a hold standing) |
| `sdk/cliproxy/auth/devyre_quota_log_test.go` | The lines as the log formatter writes them: the windows a Claude and a ChatGPT rejection name, credential and model scope, an ordinary rate limit, a provider's value that is no plain name left out, nothing for a result that holds nothing back, a hold lifted by usage and by a reset, and each reason a hold is kept |
| `sdk/cliproxy/auth/devyre_reset_since.go` | `DevyreRejectedSince`: whether the provider refused one of a credential's requests on its quota after a time, which a cooldown reset that names when the quota started over leaves standing; `DevyreLogResetKept` |
| `sdk/cliproxy/auth/devyre_reset_since_test.go` | A rejection after the time told from one before it, an unknown credential and a failure that is no quota rejection |
| `sdk/cliproxy/auth/devyre_session_cache.go` | The fork's views of a `SessionCache`: active bindings per credential, the keys bound to a credential, the live bindings and their restore with absolute expiries |
| `sdk/cliproxy/auth/devyre_session_cache_test.go` | Restoring bindings (expired, conflicting and live keys, the capacity, absolute expiries) and carrying them into a rebuilt selector with a new TTL |
| `sdk/cliproxy/auth/devyre_session_persist.go` | `SessionPersistence`: the bindings in `session-affinity.json`, loaded at start and saved when they changed, at most every 30 seconds, and on close |
| `sdk/cliproxy/auth/devyre_session_persist_test.go` | With a fake timer: save and restore, no timer while nothing changed, the flush on close, expired and malformed entries, corrupt and foreign files, the atomic replace, the capacity bound, following a rebuilt selector |
| `sdk/cliproxy/auth/devyre_transient.go` | A bound session's transient failure retries its own credential: which failures count, the budget and its waits, the retries of a call, a stream's start and its bootstrap |
| `sdk/cliproxy/auth/devyre_transient_soft.go` | What a transient failure does to its credential under session affinity with expiring-first placement: the streaks per credential and model (`devyreTransientStore`), the soft first minute `MarkResult` asks about (`devyreSoftTransient`), and putting the session of a failed failover attempt back on its credential (`devyreKeepBoundSession`) |
| `sdk/cliproxy/auth/devyre_transient_soft_test.go` | The streaks (soft for a minute, a quiet minute, a success, the bound size); through the conductor with expiring-first placement: one request's 529 leaves the credential's other sessions on it while new ones go elsewhere until it answers, a lone credential answering its client's retry, a session that tried every account kept where its cache is, a stream's session, a minute of failures cooling as upstream, round-robin placement unchanged; the selector leaving failing credentials out and a failing focus taking no sessions over |
| `sdk/cliproxy/auth/devyre_transient_test.go` | Through the conductor with a fake executor and wait: each transient failure kind, the bounded retries, credential failures, sessionless and new sessions, a credential that cooled down, a cancelled request, count tokens, a stream's start, its bootstrap and output already sent |
| `sdk/cliproxy/auth/devyre_usage_recovery.go` | `ReconcileClaudeUsage` and `ReconcileCodexUsage`: a fresh, complete usage response lifts the quota cooldowns it contradicts; a credential-wide Claude hold depends on the shared windows its rejection named, or on both when it named only a model's own allowance or overage (`claudeCredentialWindows`) |
| `sdk/cliproxy/auth/devyre_usage_recovery_test.go` | Recovery lifts a rejected subscription for every model, an account without a 5-hour limit, and several models rejected together in either order; it needs new, complete evidence, and keeps ordinary rate limits, unrelated model failures and a rejection that raced the usage call |
| `sdk/cliproxy/auth/selector_expiring_first.go` | The `expiring-first` selector, its placement order, the focus, and leaving out credentials that failed transiently a moment ago |
| `sdk/cliproxy/auth/selector_expiring_first_test.go` | Selector tests, including session affinity |
| `sdk/cliproxy/devyre_codex_account_models.go` | The learner: asks OpenAI for every Codex OAuth credential at once, one lookup at a time, at start, before a Codex client's model list (again, and waited for, for a list asked fresh: `Refresh`, once a minute at most) and when a request names an unknown model; keeps a failed credential's answer, registers a changed one again; lookups wait with a credential's held reads, said once a hold; `devyreWithAccountCodexModels` makes a credential's models what OpenAI lists for its account (with the router's image models), or the catalog with the models sent to it on trial |
| `sdk/cliproxy/devyre_model_trials.go` | `devyreModelTrials`: one provider's models sent on trial to the accounts whose list it refuses, by credential, and the models every credential refused, with when; `judge`, the result policy that takes the provider's answers (round 13, A/B's F2: shared by Claude's and OpenAI's) |
| `sdk/cliproxy/devyre_codex_model_trials.go` | A model of OpenAI's families no list names, sent on trial to the ChatGPT accounts standing on the catalog alone; such an account keeps the lists pending while the remote catalog is on its way, the backstop at most; `devyreCodexModelRefused`, OpenAI's refusal of a model on trial |
| `sdk/cliproxy/devyre_claude_account_models.go` | The Claude learner: asks Anthropic for every Claude credential that reaches it at once, one lookup at a time, at start, before a Claude client's model list (again, and waited for, for a list asked fresh: `Refresh`, once a minute at most) and when a request names an unknown model; keeps a failed credential's answer, registers a changed one again; lookups wait with a credential's held reads, said once a hold; `devyreWithAccountClaudeModels` adds what Anthropic lists for the account to the catalog's models |
| `sdk/cliproxy/devyre_claude_account_models_test.go` | With a fake clock and Anthropic: the list waits for a credential without an answer, every page is read, stale answers refresh behind the list, a list asked fresh asks again and waits unless a lookup ended within the minute, failures keep what they had and are not retried at once, an unknown model starts a lookup outside the gap, callers share one lookup, removed credentials are forgotten, gateway keys are not asked; through the real registration, a model only Anthropic lists is routed to the account and listed with Anthropic's name |
| `sdk/cliproxy/devyre_codex_account_models_test.go` | With a fake clock and OpenAI: the list waits for a credential without an answer for its version, a newer client is answered for its own, stale answers refresh behind the list, a list asked fresh asks again and waits unless a lookup ended within the minute (lists asked at once share one lookup), failures keep what they had and are not retried at once, an unknown model starts a lookup outside the gap, callers share one lookup, removed credentials are forgotten; through the real registration, a model only OpenAI lists is routed to the account, and a free plan whose catalog tier has models OpenAI does not list for it serves only what OpenAI lists (the image models kept); `devyreWithAccountCodexModels` keeps the catalog without an answer or with an empty one; a model of OpenAI's no list names goes on trial to the account whose list is refused, OpenAI's refusal takes it back and holds it off for the lists' life, and such an account waits for the remote catalog, the backstop at most |
| `sdk/cliproxy/devyre_antigravity_account_models.go` | The Antigravity learner: asks Google for the Antigravity credentials that need it, several at once, one lookup at a time, at start, when a credential is registered without an answer for its token, before a Gemini client's model list, for answers 30 minutes old and when a request names an unknown model; keeps a failed credential's answer, registers a changed one again, stops at `Shutdown`; takes the capability probe's place for an account it has an answer for (`devyreAntigravityLearnerProbes`); `devyreWithAccountAntigravityModels` makes a credential's models what Google lists for its account, with the Gemini API names it serves them under, which it publishes for the executor |
| `sdk/cliproxy/devyre_antigravity_account_models_test.go` | With a fake clock and Google: the list waits for a credential without an answer, stale answers and new tokens refresh behind it, failures keep what they had and are not retried at once, an unknown model starts a lookup outside the gap, callers share one lookup, a registered credential is asked alone (after a running lookup when it missed it), old answers are asked again on their own, the stop registers nothing, removed credentials and their failures are forgotten and token-less ones kept, the probe stands aside only for an account with a usable answer; the request's path, project, token, agent, base URLs and refusals; through the real registration, two accounts serving what Google lists for each (never the Claude provider's ids) with their names in both model lists, web search, configured aliases and exclusions; end to end, two accounts added through the service and asked once each, the probe only before their answers, and requests reaching the stand-in as the variant on the account that serves it |
| `sdk/cliproxy/devyre_service_config_test.go` | Strategy aliases, settings and hot reload through the service config |
| `sdk/cliproxy/devyre_session_affinity.go` | `devyreRoutingSelector`: the selector a routing reload builds takes the current one's session bindings; the persistence of the session bindings, and of the Claude conversations' continuity beside them, through the service's start, config applies and stop, and where the files live |
| `sdk/cliproxy/devyre_session_affinity_test.go` | Bindings kept across routing reloads that change the gate and the TTL; bindings and a conversation's pinned date across two real runs of the service stopped by a cancelled context; the file's place; `session-affinity-persist` off and back on, a rebuilt selector followed, and neither file written without session affinity |
| `sdk/cliproxy/executor/devyre_interrupt.go` | What the handler and the Codex executor share about `response.interrupt`: the outcomes, `DevyreResponseInterrupter`, the disabled-credential error and the local answers (`DevyreInterruptReply`) |
| `sdk/cliproxy/session/devyre_agent_type.go` | `applyClaudeAgentType`: the agent type a Claude Code subagent's request names (`X-Claude-Code-Agent-Type`), lowercased, and a `fork` marked as one |
| `sdk/cliproxy/session/devyre_agent_type_test.go` | Claude Code's own subagent requests with and without the agent type: a fork, a general-purpose subagent, a type in capitals, a value that is no type, a main thread naming one, and a session from `metadata.user_id` |
| `test/devyre_scripts_test.go` | Runs the PowerShell scripts with `powershell.exe` against a fake `tailscale status` and a fake management API (skipped without Windows PowerShell): the `allowed-hosts` that `tailnet-trust.ps1` writes, and its device selection (new devices only by exact MagicDNS name, renamed automation hosts, confirmation, the automation guard); `new-secrets.ps1 -Rotate` keeping the `tailnet-auth` block that the server wrote, with a fake `docker` first on `PATH`; the `cpa-common.ps1` helpers that `exposure-check.ps1` reads `allowed-hosts` with; `update-panel.ps1` on a copy of the panel folder with a fake `gh`, vendoring a release only when it matches its sha256 digest and is an HTML page, and writing its record |

### Conflict hotspots

These are all the upstream files the fork edits. Each edit is a small hunk, marked with a `// devyre:` comment where the reason is not obvious. When a sync conflicts here, keep upstream's new code and re-apply our hunk.

| File | Our change |
|---|---|
| `cmd/server/main.go` | `argvFlagConsumesValue` lists `lifeline-stdin`, `password-stdin` and `auth-files-key-stdin` among the flags that take no value; right after `flag.Parse` one call reads the password line (`devyreApplyPasswordStdin`) and the next the key line (`devyreApplyAuthFilesKeyStdin`), and one right after the auth dir is resolved seals its plaintext files (`devyreSealAuthDir`). The flags themselves are registered in `cmd/server/devyre_lifeline.go` and `devyre_auth_seal.go`. It exits 1 when the service could not run (another router holds the auth folder), so a supervisor sees a failure. |
| `config.example.yaml` | A `devyre:` comment above `disable-control-panel` says the panel is built in, so `disable-auto-update-panel` and `panel-github-repository` have no effect, and `panel-github-repository` names the panel fork; a commented `management.tailnet-auth` block with every setting off; `routing:` documents `expiring-first`, a commented `session-affinity-persist` (whose comment also names `claude-continuity.json`), and the `expiring-first` (gate, headroom, log) and `quota-observation` blocks; `upstream.claude` documents a commented `mcp-alias-secret`. |
| `go.mod`, `go.sum` | `golang.org/x/net` at least v0.64.0, `github.com/pion/dtls/v3` v3.1.15, `golang.org/x/crypto` v0.57.0, `golang.org/x/text` v0.42.0 and `github.com/go-git/go-git/v6` v6.0.0-alpha.5, `github.com/andybalholm/brotli` v1.2.7 and `github.com/klauspost/compress` v1.20.3: the releases that fix GO-2026-6603, -6610, -6611, -6612, -6617, -6629, -6354, -6355, -6213, -6214, -6888 and -6865, which govulncheck found the server reaching. On a conflict take the newer of upstream's version and ours. |
| `internal/api/handlers/management/api_tools.go` | Three hunks hook the usage cache into `APICall`: a lookup after `auth_index` and `url` are parsed, complete or fail after the upstream call, and a record on success. `/v0` and `/v8` share this handler. `apiCallTransport` hands its transport (upstream's body, now `apiCallProxiedTransport`) to `standin.Transport`. |
| `internal/runtime/executor/helps/utls_client.go`, `internal/auth/claude/utls_transport.go` | `NewUtlsHTTPClient` and `NewAnthropicHttpClient` hand their round tripper to `standin.Transport`, which a build for tests alone changes ([A build for tests](#a-build-for-tests)). |
| `internal/api/handlers/management/quota.go` | Two hunks in `ResetQuota`: the body's `observed_before`, read by `h.devyreResetAt`, which may answer `kept` before upstream resets anything; and after upstream reset the cooldown, `h.devyreQuotaReset(updated, resetAt)` forgets the credential's readings up to that time (`devyre_quota_reset.go`). |
| `internal/api/handlers/management/auth_files.go` | `extractCodexIDTokenClaims` also emits `chatgpt_plan_type`, the key T3 Code reads. `listAuthFilesFromDisk` reads through `authseal.ReadFile`, and `buildAuthFileEntryLocked` lists `account_uuid` and `organization_uuid` (`devyreAddAccountIdentity`). `ListAuthFiles` adds `sign_in` (`devyreAddSignIn`) to each entry of a v8 listing. |
| `internal/api/handlers/management/auth_files_crud.go` | `DownloadAuthFile` and `buildAuthFromFileData` read through `authseal.ReadFile`, `writeAuthFile` writes through `authseal.WriteFile`. `DeleteAuthFile` deletes through `devyreDeleteAuthFileByName`, which ends a long-lived token the file held, and its one-name answer says so (`devyreLongLivedAnswer`). |
| `internal/api/handlers/management/auth_files_fields.go` | `setSourceAuthFileDisabled` reads and writes through `authseal`, `mergeExistingAuthFileMetadata` and `saveTokenRecord` read through `authseal.ReadFile`. `saveTokenRecord` takes the account's earlier files over through `sdkAuth.TakeEarlierFiles` and `RemoveEarlierFiles`, in place of upstream's Claude-only legacy migration. |
| `internal/api/handlers/management/auth_files_provider_oauth.go` | `RequestAnthropicToken`, `RequestCodexToken` and `RequestAntigravityToken` read `redirect_port` first (`devyreOAuthRedirect`; Antigravity's redirect is `antigravity.LoopbackRedirectURI`, in `internal/auth/antigravity/devyre_redirect.go`), and build the authorize URL and exchange the code through `devyreClaudeAuthURL`/`devyreClaudeExchange` and `devyreCodexAuthURL`/`devyreCodexExchange`, which fall back to upstream's calls without it. `RequestAnthropicToken` reads `long_lived` (`devyreClaudeLongLived`), passes it to both, and ends the long-lived token a sign-in replaces once the new one is saved. |
| `internal/auth/claude/anthropic_auth.go` | `GenerateAuthURL` and `ExchangeCodeForTokens` became wrappers passing `RedirectURI` to unexported `generateAuthURL` and `exchangeCodeForTokens`, which take the redirect as a parameter. `RefreshTokens` takes the credential's name and sends its request through `tokenrefresh.Refresh`, without the profile lookup; the refresh's own block, single flight and retry loop (`RefreshTokensWithRetry`) are gone. `generateAuthURL` takes the scope, `exchangeCodeForTokens` whether the token is long-lived (`expires_in` in its body, `devyreLongLivedTokenData`, `devyreLongLivedLookup` in place of the companion lookups), and the answer's `scope` is read. |
| `internal/auth/codex/openai_auth.go` | `GenerateAuthURL` became a wrapper passing `RedirectURI` to an unexported `generateAuthURL`. `RefreshTokens` takes the credential's name and sends its request through `tokenrefresh.Refresh`, which reads its 401 as Claude's (an end only where its code names one); its single flight and retry loop (`RefreshTokensWithRetry`, `isNonRetryableRefreshErr`) are gone. |
| `internal/auth/claude/anthropic_auth_test.go`, `internal/auth/codex/openai_auth_test.go` | The refresh tests call `RefreshTokens` with a credential name and reset `tokenrefresh`; a Claude refresh no longer looks the profile up; ChatGPT's no longer replays a lost answer, honours Retry-After and names the end of a sign-in, and its 401 ends the sign-in only where its code names the token ended, a bare one on several accounts at once passing (round 18 of Anvil's convenience audit, F7). |
| `internal/runtime/executor/claude_executor_auth.go`, `codex_executor_auth.go`, `cmd/fetch_codex_models/main.go` | Call `RefreshTokens` with the credential's name. The executors keep the answer's end of the sign-in (`NoteSignInEnd`). Claude's looks the profile up in `AfterRefresh` (`RefreshFollower`), once the rotated tokens are saved. `isClaudeSetupToken` reads a setup token's marks and scope through `cliproxyauth.SetupTokenMarked`. |
| `internal/auth/claude/token.go`, `internal/auth/codex/token.go`, `internal/auth/kimi/token.go`, `internal/auth/xai/token.go`, `internal/auth/vertex/vertex_credentials.go` | `SaveTokenToFile` writes through `authseal.WriteJSON` (the bytes its encoder wrote, sealed with a key, replaced atomically) in place of `os.Create` and the encoder. Claude's and Codex's storages carry `RefreshTokenExpiresAt` (`refresh_token_expires_at`). `ClaudeTokenStorage` also keeps a long-lived token's `scope`, `setup_token` and `revocation_token`. |
| `internal/auth/claude/anthropic.go`, `internal/auth/codex/openai.go` | `ClaudeTokenData` and `CodexTokenData` carry `RefreshTokenExpiresAt`, which the code exchange sets from the answer's `refresh_token_expires_in`, `CreateTokenStorage` copies and `UpdateTokenStorage` keeps the earlier of (`tokenrefresh.EndAfterRefresh`). `ClaudeTokenData` also carries a long-lived token's `Scope`, `LongLived` and `RevocationToken`. |
| `sdk/cliproxy/auth/metadata_merge.go` | `IsAuthTokenPayloadKey` takes `refresh_token_expires_at` and `sign_in_ended`: a new sign-in never takes the old one's end, and a refresh's always applies. `MergeRefreshedAuth` takes the refresh's sign-in state. It also takes a long-lived token's mark (`setup_token`), `scope`, `scopes` and `revocation_token`, which a four-week sign-in after it must not take. |
| `sdk/cliproxy/auth/conductor_refresh.go` | `refreshAuthForRequestAtEpoch` counts itself in flight (`devyre.refreshes`) for a shutdown to wait for. `shouldRefresh`, `markRefreshPending`, `tryRefreshAfterUnauthorized` and `refreshAuthForRequestAtEpoch` (unless forced) leave an ended sign-in alone (`hasEndedSignIn`). A failed refresh goes to `applyRefreshFailure` in place of upstream's branch (and its invalid-grant backoff, `invalidGrantBackoffDuration`, which is gone); one that worked clears the sign-in state, is saved without its caller's cancellation, logs the change and then runs `followRefresh`; one whose tokens were replaced meanwhile is dropped. `shouldRefresh` never refreshes a long-lived token (`LongLived`). `StopAutoRefresh` stops the terms tries (`devyreStopTermsTries`). |
| `sdk/cliproxy/auth/auto_refresh_loop.go` | `nextRefreshCheckAt` never schedules an ended sign-in, and puts a credential's due time its spread into the lead (`spreadLead`); `shouldRefresh` in `conductor_refresh.go` agrees. The loop notes each pass (`notePass`), and `handleDue` lets `waitForNetwork` hold due refreshes after a wake; `resetTimer` records whether the timer is armed. `nextRefreshCheckAt` never schedules a long-lived token. |
| `sdk/cliproxy/auth/conductor_lifecycle.go` | `updateInternal`, replacing a credential with the same tokens, keeps what their refreshes said (`devyreKeepSignInState`); a refresh's update goes through `rebaseRefreshedAuth` before the registration check; a watcher's replacement holding a spent refresh token keeps the newer ones and is written (`keepUnspentTokens`). `persist` asks `admits` and records `landed` in place of upstream's watermark, which moved for every save asked for, and reports each save to `devyreNoteSave`; `authPersistLock` carries `wrote` and `known`. `Register`, `updateInternal` and `Load` give the log each credential's names (`nameInLog`), and `Remove` and a `Load` without one say it unloaded (`unnameInLog`): the log names no address. |
| `sdk/cliproxy/auth/types.go` | `Auth` carries `devyreSignIn`, a passing refresh failure in memory. `devyreLongLived`: an inference-only token's first and last reply, in memory. `devyreHold`: its account refused whatever it is asked (why, since, its next try, the model it came on), in memory. |
| `sdk/cliproxy/auth/conductor_refresh_disabled_test.go`, `conductor_scheduler_refresh_test.go` | An invalid grant, or (for another provider's refresh, read by its text) a 401 at the token endpoint, ends the sign-in instead of being retried with a backoff. |
| `internal/client/codex/live/media_test.go`, `internal/client/codex/live/tcp_proxy_test.go`, `internal/discovery/discovery_test.go` | The five tests that listen beyond loopback call `testnetworks.Need` first. |
| `sdk/cliproxy/auth/auto_refresh_loop_test.go` | The due times of a provider's lead include the credential's spread. |
| `internal/auth/meta/meta.go` | `SaveTokenToFile` reads the old file through `authseal.ReadFile` and writes through `authseal.WriteFile` in place of its own temporary file and rename. |
| `internal/api/handlers/management/config_basic.go` | `normalizeRoutingStrategy` accepts `expiring-first`, so `PUT /routing/strategy` does too. |
| `internal/api/handlers/management/handler.go` | Two hunks: `Middleware()` asks `devyreTailnetAuthorize` first and skips the key for a trusted request, and the missing-key branch of `AuthenticateManagementKey` no longer calls `fail()`, so only a wrong key counts toward the ban (RESP's commands before `AUTH`, which ask with an empty key only to learn whether the IP is banned, included). |
| `internal/api/server.go` | Starts the quota observer once, right after the management handler is created, and the line after it loads the focus (`devyreLoadRoutingFocus`). One line adds `devyreTailnetContext` to the engine, so the proxy API's keyless check reads the live config. One `if`, after the keep-alive setup, registers the lifeline's `/keep-alive` (`devyreEnableKeepAliveProbe`), and the line after it keeps the listen report. The `devyre` field (`devyreServerState`) holds the fork's own server settings. `Start` calls `devyreReportListen` twice: when `net.Listen` fails, and right before the first connection is accepted. |
| `internal/api/server_management.go` | `serveManagementControlPanel` calls `devyreDenyFraming`, and once the control panel is known to be enabled it answers through `devyreServePanel` and returns, so upstream's file-or-download path after it never runs. |
| `internal/api/server_management_v8.go` | Three lines register `GET /v8/management/routing/quota-readings`, `/v8/management/routing/focus` (`devyreRegisterRoutingFocus`, its `GET`, `PUT` and `DELETE`) and `GET /v8/management/auth/session`. One more registers `POST /routing/quota-readings` (`PassRoutingQuotaReading`, devyre_passed_readings.go). |
| `internal/api/server_middleware.go` | Two hunks: `accessAuthMiddleware` falls back to `devyreKeylessProxyAccess` after the API keys fail with a 401, and `serveExampleAPIKeyWarningPage` calls `devyreDenyFraming`. |
| `internal/api/server_options.go` | The `devyreKeepAliveProbe` and `devyreListenReport` fields that `WithDevyreKeepAliveProbe` and `WithDevyreListenReport` set. |
| `internal/api/server_routes.go` | `AttachWebsocketRoute` uses `devyreKeyOnlyAuthMiddleware`, so `/v1/ws` is never keyless. |
| `internal/cmd/run.go` | With the stdin lifeline on, `StartServiceWithPluginHost` runs until the lifeline ends (`devyreWithLifeline`) instead of applying the 10-second keep-alive idle limit. `StartService` and `StartServiceWithPluginHost` return why the service could not run. |
| `internal/client/codex/models/models.go` | `loadCodexClientModelTemplates` returns its templates through `devyreWithAccountTemplates`. |
| `internal/registry/model_updater.go`, `codex_client_models_updater.go`, `devin_models_updater.go` | Each `run…Updater` is one `devyreRefreshLoop` call in place of the start refresh and the ticker loop (upstream's `periodicRefresh`, `tryPeriodicRefresh` and `tryStartupRefresh` went with it), and each `tryRefresh…` returns whether the catalog was fetched and taken. `RemoteCatalogLoading`: the models catalog's updater runs and no download was taken yet, which a ChatGPT account standing on the catalog alone waits for (round 13, A/B's F2). |
| `internal/config/config_defaults.go` | `DefaultPanelGitHubRepository` points at the panel fork; nothing fetches from it. |
| `internal/config/config_types.go` | The `Strategy` comment, the `SessionAffinityPersist` (`routing.session-affinity-persist`), `ExpiringFirst` and `QuotaObservation` fields on `RoutingConfig`, and `RemoteManagement.TailnetAuth` (`management.tailnet-auth`). |
| `internal/config/config_yaml.go` | `isKnownDefaultValue` keeps explicit zero values of the pointer-backed routing settings (`devyreKeepsExplicitZero`), so a save does not drop them. |
| `internal/config/sdk_config.go` | `ClaudeCodeConfig.MCPAliasSecret` (`claude-code.mcp-alias-secret`, `upstream.claude.mcp-alias-secret` in the v8 layout), kept out of the JSON view with `json:"-"`. |
| `internal/managementasset/updater.go` | `defaultManagementReleaseURL` and `defaultManagementFallbackURL` point at the panel fork's releases; never restore `cpamc.router-for.me`. `StartAutoUpdater` returns through `devyreSkipAutoUpdater` (which logs the panel served) and `EnsureLatestManagementHTML` through `devyreRefuseDownload`, so no updater starts and nothing is downloaded, whoever calls them. |
| `internal/pluginhost/auth_callbacks.go` | The auth-file listing, `authPhysicalJSONByIndex` and `buildAuthFromFileData` read through `authseal.ReadFile`, `saveAuthFile` writes through `authseal.WriteFile`. |
| `internal/pluginhost/auth_provider.go` | `pluginTokenStorageFileCurrent` reads through `authseal.ReadFile`, and `atomicWriteFile` writes through `authseal.WriteFile`. |
| `internal/runtime/executor/claude_executor_execute.go` | Passes `e.cfg` to `resolveClaudeMCPAliasOptions`. Each Claude upstream refusal goes through `devyreClaudeRefusal` (devyre_claude_long_lived.go). |
| `internal/runtime/executor/claude_executor_request.go` | `resolveClaudeMCPAliasOptions` takes the config and returns its `devyreClaudeMCPAliasSecret` first, when one is set. A confirmed native client's `X-Claude-1P-Request-Class` and `X-Claude-Code-Prompt-Id` are passed on as it sent them, and `claudeWireHeaderCasing` knows its `x-claude-*` names; upstream makes them up too, which is left out ([Upstream reviewed](#upstream-reviewed)). `claudeRequestSupportsEffort` keeps the effort beta of a Haiku request that sets an effort. |
| `internal/runtime/executor/claude_executor_stream.go` | Passes `e.cfg` to `resolveClaudeMCPAliasOptions`. Each Claude upstream refusal goes through `devyreClaudeRefusal` (devyre_claude_long_lived.go). |
| `internal/runtime/executor/claude_executor_test.go` | `TestResolveClaudeMCPAliasOptions` passes a nil config to `resolveClaudeMCPAliasOptions`. |
| `internal/runtime/executor/claude_executor_tokens.go` | Passes `e.cfg` to `resolveClaudeMCPAliasOptions`. Each Claude upstream refusal goes through `devyreClaudeRefusal` (devyre_claude_long_lived.go). |
| `internal/runtime/executor/antigravity_executor_execute.go`, `antigravity_executor_stream.go`, `antigravity_executor_tokens.go` | `Execute`, `ExecuteStream` and `CountTokens` begin with `devyreAntigravityAccountModel`. |
| `internal/runtime/executor/helps/claude_diagnostics.go` | `claudeDiagnosticsState` carries `devyrePersistence`, and `BeginClaudeContinuity`, `PinClaudeSessionDate` (when it pins) and `CommitClaudeContinuity` end their change with `devyreContinuityChangedLocked()`, so every change to the continuity schedules a save. |
| `internal/runtime/executor/helps/claude_ratelimit.go` | `isOverageOrFableOnlyRejection` answers yes, right after its shared-window check, for a rejection `devyreModelAllowanceRejection` reads as the model's own (`devyre_claude_model_allowance.go`): it is then neither credential-wide nor given the allowance's long deadline. |
| `internal/runtime/executor/helps/claude_ratelimit_test.go` | The `missing utilization` case of `TestClaudeHeadersIndicateUnifiedRateLimitRejection_OverageRejection_UtilizationBoundaries` expects the model's own rejection: a 5-hour window the 429 reports nothing of is none every model shares. |
| `internal/runtime/executor/codex_websockets_duplex.go` | A `response.interrupt` case next to `response.steer` in the writer's switch hands the frame to `devyreDuplexInterrupt` instead of the `default:` rejection. The writer begins the read deadline anew before a create sent while no response runs (`devyre_codex_deadline.go`). |
| `internal/runtime/executor/codex_websockets_session.go` | The `devyre` field (`devyreCodexResponses`) on `codexWebsocketSession`, and one line in `readUpstreamLoop` that calls `devyreObserveUpstream` for every text frame before any request reads it. `activate` begins the read deadline anew, and the ping and pong handlers do while a response runs (`devyreHeardFrom`). |
| `internal/runtime/executor/codex_websockets_stream.go` | The per-response read loop's empty `response.incomplete` check skips the end of a response this router interrupted (`devyreInterruptedEnd`). |
| `internal/runtime/executor/openai_compat_executor.go` | A stream that closed with neither `finish_reason` nor `[DONE]` fails for a Claude client as for a Responses one, with an error that does not hold the key (`devyre_truncated_stream.go`). |
| `internal/translator/openai/openai/responses/openai_openai-responses_response.go` | Content comes through `contentPieces`; a streamed tool call without an index takes `omittedToolIndex`; a call whose arguments are not yet JSON is not done at `finish_reason`. |
| `internal/translator/openai/openai/responses/openai_openai-responses_request.go` | `relayToolImages` after the tool messages are aligned; a call without arguments is sent with `{}`. |
| `internal/translator/claude/openai/responses/claude_openai-responses_response.go` | `model_context_window_exceeded` ends a response as incomplete. A refusal stays completed and `pause_turn` incomplete, unlike upstream's ([Upstream reviewed](#upstream-reviewed)). |
| `internal/store/gitstore.go` | `isRepositoryCorruptionError` also takes a file missing from the object store (`isObjectStorePath`): go-git v6 keeps a packfile's handle once it has opened it, and reports a `.pack` gone after that as the file's own "not exist", not as `ErrPackfileNotFound`. |
| `internal/watcher/clients.go` | `reloadClients`, `addOrUpdateClientLocked` and `loadFileClients` read through `authseal.ReadFile`, so the hash is the plaintext's. |
| `internal/watcher/events.go` | `authFileUnchanged` reads through `authseal.ReadFile`, and `handleEvent` debounces a remove only while the file is there (`devyreAuthFileExists`); a remove or rename that finds the file there with new contents logs "auth file replaced", a removal "auth file removed" (round 17 of Anvil's convenience audit, A9: both logged "auth file changed (REMOVE)… processing incrementally", 398 lines on a Mac, each a save). `start` calls `devyreWatchConfigDir`. |
| `internal/watcher/synthesizer/file.go` | `Synthesize` reads through `authseal.ReadFile`. |
| `internal/watcher/diff/config_diff.go` | `BuildConfigChangeDetails` reports `claude-code.mcp-alias-secret` created, updated or deleted, never its value. |
| `sdk/api/handlers/claude/code_handlers.go` | `ClaudeModels` calls `claudeaccountmodels.Ensure` before it builds the list, `claudeaccountmodels.Refresh` for a list asked fresh (`handlers.ListAskedFresh`). |
| `sdk/api/handlers/gemini/gemini_handlers.go` | `GeminiModels` calls `antigravityaccountmodels.Ensure` before it builds the list. |
| `sdk/api/handlers/handlers_routing.go` | `getRequestDetailsWithOptions`, when no provider serves the model, asks `codexaccountmodels.Resolve` once and looks again, then `claudeaccountmodels.Resolve`, then `antigravityaccountmodels.Resolve`; its "unknown provider for model" answer is a `NewUnroutableModelError`, not a plain error (the `errors` import went with it). |
| `sdk/api/handlers/openai/openai_handlers.go` | `OpenAIModels` calls `codexaccountmodels.Ensure` with the client's version before it builds a Codex client's list, `codexaccountmodels.Refresh` for a list asked fresh (`handlers.ListAskedFresh`). |
| `sdk/api/handlers/openai/openai_responses_websocket.go` | Six hunks in `ResponsesWebsocket`: it starts `devyreStartSocketReader` in both modes (with steering on, the duplex input is that reader's channel, and upstream's `readResponsesWebsocketInput` is left unused); the loop reads every frame from that channel, taking the context's cancel cause as the read error; and a forward that ended because the reader cancelled the request logs at info, not as a failure; and it tells the forward whether the request is pinned to one credential (`devyre_usage_limit.go`). The upstream's disconnect signal leaves a usage limit to the stream, and a usage limit no other credential serves past is told rather than replayed (`limitIsLast`). |
| `sdk/api/handlers/openai/openai_responses_websocket_forward.go` | `forwardResponsesWebsocket` ends a response on `response.incomplete` as on `response.completed`, so an interrupted response no longer closes the client socket. `shouldExposeResponsesUpstreamError` exposes the router's own unroutable model answer (`handlers.IsUnroutableModel`). A model cooldown goes through `asUsageLimitRefusal` before it is written, unless the request is pinned to one credential (`pinned`, a new option), and the usage limit it may become is exposed too (`devyre_usage_limit.go`). An upstream's usage limit is exposed when `limitIsLast`, a new option, says so. |
| `sdk/auth/filestore.go` | `Save` reads and writes a metadata-only auth through `authseal` (a sealed file it cannot open is replaced like a missing one), and `readAuthFiles` reads through `authseal.ReadFile`. |
| `sdk/auth/manager.go` | `Login` reads the existing file through `authseal.ReadFile`, and takes the account's earlier files over through `TakeEarlierFiles` and `RemoveEarlierFiles`, in place of upstream's Claude-only legacy migration. |
| `sdk/cliproxy/auth/conductor.go` | The `devyre` field (`devyreManagerState`) on `Manager`. `RefreshFollower`: an executor's work once a refresh's tokens are saved. `Result.SentWith`: the digest of the token the request carried. |
| `sdk/cliproxy/auth/conductor_cooldown.go` | `MarkResult` hands each result to `devyreSoftTransient` right after the result policy; when that keeps a transient failure soft, it has recorded the failure and `MarkResult` returns. After it has applied a result, one line hands the credential as it left it to `devyreLogQuotaHold` (`devyre_quota_log.go`). `MarkResult` takes the request's `SentWith` from its context, spares a replaced token's refusal (`devyreResultForCredential`) notes an inference-only token's reply (`devyreAfterResult`) and holds an account refused whatever it is asked (`devyreHoldAccount`), setting its try at the hold's end (`devyreArmHoldTry`); `isRequestInvalidError` never takes an account's refusal (`devyreAccountRefusal`) for the request's. |
| `sdk/cliproxy/auth/conductor_execution.go` | `executeMixedOnce` and `executeCountMixedOnce` hand a failed attempt to `devyreRetryTransient` right after the 401 refresh, and return when the request ended during its wait. Where they and `executeStreamMixedOnce` end a request with its last error once no credential is left to try, outside Home's rounds, `devyreLimitOverSignIn` may end it as the limit instead (`devyre_limit_refusal.go`). `executeStreamMixedOnce` ends a request whose client's websocket met a usage limit (`devyreSocketMetLimit`). |
| `sdk/cliproxy/auth/conductor_selection.go` | `availableAuthsForRouteModelWithPriorityMode` refuses with the model cooldown when `devyreLimitOf` says the candidates are held for a limit beside ones out until someone acts, in place of upstream's "every candidate cools down", which also drops its count of cooling candidates (`devyre_limit_refusal.go`). |
| `sdk/cliproxy/auth/conductor_stream.go` | `executeStreamWithModelPool` takes a `devyreTransientRetry` budget per attempt and hands a failed start to `retryStart` and a failed bootstrap to `retryBootstrap`, each right after the 401 refresh. |
| `sdk/cliproxy/auth/scheduler.go` | `unavailableErrorLocked` and `mixedUnavailableErrorLocked` summarize each shard's candidates (`devyreLimitLocked`) and refuse with the model cooldown when the summary says so, in place of upstream's count of cooling candidates (`devyre_limit_refusal.go`). |
| `sdk/cliproxy/auth/selector.go` | Three conditions in `SessionAffinitySelector`, where it reuses a binding (the explicit-session cache hit, the fallback-key cache hit and the LCP match in `pickLCP`), also ask `devyreFocusTakesOver`; a yes treats the bound credential as unavailable, so the upstream reselect-and-rebind path runs. `SessionAffinitySelector` carries a `devyre` field (`devyreAffinityState`). `Pick` hands its fallback a placement through the context (`withPlacement`): a failover when the bound credential is unavailable (`devyreFailover`) or when a credential failure suspended the binding (`devyrePlacementFor`), a new placement otherwise; its `bind` ends a suspended binding, the failover lines name `from=` and the pick's `reason=`, and a subagent that says it is not a fork takes its parent's binding only with headroom (`devyreJoinsParent`). `extractExplicitSessionIDs` records the agent type the request names in its metadata (`devyreSetAgentType`). A cache hit, and a fork or alias joining its parent's binding, mark the request's metadata with that credential (`devyreMarkBound`) for the transient retries. `OnResult` suspends the binding it removes for a credential failure (`devyreSuspend`), and `InvalidateAuth` the bindings of the removed credential (`devyreSuspendAuth`). A cache hit and a fallback cache hit log at debug, not info. `isAuthBlockedForModel` blocks a credential whose account is held (`devyreHold`) for every model, one never asked of it too. |
| `internal/logging/gin_logger.go`, `gin_logger_test.go` | A request answered below 400 logs at debug, not info; a refused one still at warn or error. |
| `internal/logging/global_logger.go` | `LogFormatter.Format` writes each line through `Redact` (`devyre_redact.go`): no line names an address; its time in UTC with its Z (`LogTimeLayout`, `devyre_log_time_test.go`), which the management log reader takes beside the local times rotated files keep (`parseTimestamp`, `devyre_log_time_test.go`). |
| `sdk/cliproxy/session/info.go` | `SessionInfo` carries `AgentType`, and the two Claude Code branches of `ExtractSessionInfo` (the session header, `metadata.user_id`) call `applyClaudeAgentType` for a subagent. |
| `sdk/cliproxy/auth/session_cache.go` | `SessionCache` carries `devyreOnChange`, and `replaceAliasGroupsLocked` and `removeAliasGroupLocked` end with `devyreChangedLocked()`, so every change to the bindings schedules a save. |
| `sdk/cliproxy/antigravity_models.go` | The request of `fetchAntigravityModelHintsFromURL` moved into `fetchAntigravityAvailableModels`, which takes the request body and returns the answer's body and an error naming the status, for the Antigravity learner too; `asyncProbeAntigravityCapabilities` returns right after its first check when `devyreAntigravityLearnerProbes` says the learner's answer for the account takes its place. |
| `sdk/cliproxy/service.go` | The `devyreSessions` field (`devyreSessionState`) and the `devyreAuthDir` field (the held auth folder) on `Service`. |
| `sdk/cliproxy/service_config.go` | `expiring-first` aliases in `normalizedRoutingRuntimeState`, construction in `newRoutingSelector`, and the gate, headroom and log settings in `routingRuntimeState`. That struct must stay comparable: no pointers, maps or slices. `applyManagerConfig` builds a changed selector through `devyreRoutingSelector`, which carries the session bindings over, and then calls `devyreApplySessionPersistence`. |
| `sdk/cliproxy/service_lifecycle.go` | `Run` calls `devyreStartSessionPersistence` right before the server starts, and `devyreStartCodexAccountModels`, `devyreStartClaudeAccountModels` and `devyreStartAntigravityAccountModels` right after `registerModelRefreshCallback`; `Run` holds the auth folder (`devyreHoldAuthDir`) right after it makes sure it exists, and gives the refresh loop its network probe (`devyreLookAtTheNetwork`) right before it starts it; `Shutdown` calls `devyreSettleCredentials` and `devyreStopAntigravityAccountModels` right after `StopAutoRefresh`, and `devyreStopSessionPersistence`, `devyreFlushCredentials` and `devyreReleaseAuthDir` right after the server stopped. |
| `sdk/cliproxy/service_models.go` | The Codex OAuth branch of `registerModelsForAuthWithCache` passes the plan's catalog models through `devyreWithAccountCodexModels` before the exclusions, and the Claude branch, unless a configured key names its own models (`configuredModels`), through `devyreWithAccountClaudeModels`. The Antigravity branch passes the catalog's models, after the exclusions, through `devyreWithAccountAntigravityModels` with the exclusions. |

If upstream deletes the `/v0/management` routes, `TestT3Hub_*` fails first. Restore the three routes T3 uses (`GET auth-files`, `POST api-call`, `POST reset-quota`) in `internal/api/devyre_v0_shim.go`.

Upstream main has had its own `response.interrupt` support since after this fork's last sync (`6331b38b` and `d318bcc3`, upstream issues #6456 and #6483), with a reader in the same places. On the sync that brings it, keep upstream's reader and executor method and drop ours, then check what upstream still lacks and re-apply only that, with the `TestDevyre*Interrupt*` and `TestDevyreResponsesClientDisconnect*` tests as the check. In October 2026 it still answered an interrupt it could not forward with an `error` event, the failure described in [Codex response.interrupt](#codex-responseinterrupt), and still reported an interrupted response that ended without output as an empty-response failure.

## A sign-in's life

Each Claude and ChatGPT account is a sign-in that lasts until its provider ends it, kept alive by
refreshing its access token. A refresh token is single use: once the provider has answered a
refresh, the old one is spent, so an answer that never reaches the token file is a sign-in lost.

### One refresh policy

Claude's and ChatGPT's refreshes go through `internal/auth/tokenrefresh`, which both had their own
copy of before. ChatGPT's sent a request again, three times in three seconds, after any failure
but `refresh_token_reused`, including one whose answer was lost on the way back: the provider may
have spent the token, and the replay then fails for good. Now, for both:

- One request at a time a refresh token (a flight its callers share), at most two refreshes at
  once a provider, and each refresh bounded by its own 30 s, which outlives its caller: a request
  whose client went away still lands its answer. The caller that leads a flight waits for the
  provider's slot with its own context; when it gives up before anything was sent, another
  caller of the token leads it instead, and the one that gave up gets `ErrNotSent`, which changes
  nothing of the sign-in. Before, a request's deadline failed the refresh loop's caller beside it
  too, as a lost answer retried in five minutes.
- A request goes again only after a 5xx, at +1 s and +2 s: the server took nothing. Never after a
  transport error once the request went out, nor after a 200 that cannot be read.
- A 429 holds every refresh of its provider until its Retry-After (seconds, a date or
  `Retry-After-Ms`, within 5 s and an hour, a number too large to read the hour); one that says
  none, or a date already past, holds it a minute, doubling with
  each further 429 of the provider up to an hour, until one of its refreshes works. The ones in the
  hold send nothing, but for a credential's last try before its access token ends
  (`tokenrefresh.LastTryLead`, two minutes before it: `WithAccessEnds`), which goes through the
  hold: no hold runs an access token out untried. Before round 16 of Anvil's convenience audit
  (A2) the hold was cut to 5 minutes, so a provider that said to wait 30 was asked again after 5,
  spending the limit it waited out, and one that said nothing held for 5 s.
- The failure says what it means for the sign-in (`tokenrefresh.Kind`): ended, reused, revoked,
  on hold or refused, which no retry can change; unreachable (the request never left: no
  connection, by the HTTP trace, or a DNS or dial error), lost (it left and no readable answer
  came), rate limited, a server error, blocked (a Cloudflare page, or another page in place of
  the endpoint's answer: a 403 whose body is no JSON, a proxy's or a captive portal's, read as the
  endpoint's own refusal before round 15 of Anvil's convenience audit, A1), forbidden (a 403 of
  the endpoint's own, in JSON or empty: read as Cloudflare's before round 14, A/B's F2), or another
  4xx. Anthropic's words for a token ended
  (`tokenrefresh.EndedWords`: "OAuth token has been revoked", an organization's access revoked,
  "OAuth token has expired", and the rest Claude Code classes so) end the sign-in at the token
  endpoint in a 400, a 401 or a 403 as they do on the API (revoked, or ended at its time limit):
  before that round, a refresh refused in them was retried every five minutes for good.

### When a sign-in ends

Claude ends a sign-in about four weeks after it was made (Machine's log, 2026-11-17 to 11-26: four
accounts refused at a routine refresh with `invalid_grant` "Refresh token expired", 27 to 29 days
after their first sign-in, the refresh four hours before having worked). Its token answer says
when, in `refresh_token_expires_in`, and Claude Code 2.1.332 keeps it as `refreshTokenExpiresAt`:
now plus it at a sign-in, the earlier of the kept and the new one at a refresh, since refreshing
never extends a sign-in.

The fork keeps it the same way in the sealed token file, as `refresh_token_expires_at`
(`sdk/cliproxy/auth/devyre_sign_in.go`), and lists it in the v8 credential listing as
`sign_in.ends_at` (never in `/v0`). A new sign-in replaces it: the key is a token payload key, which
a sign-in never takes from the file it replaces. ChatGPT's end is kept only if its answer gives
`refresh_token_expires_in`; its ID token says nothing of it. As in Claude Code, one refresh only
ever moves a kept end earlier, since its answer may give a fresh lifetime rather than what is
left, and an end later than the real one would say a sign-in lasts when it does not. A sign-in made
before ends were kept learns its end from two answers instead (2026-11-28,
`tokenrefresh.EndAfterAnswers`): the token file holds the end the last answer gave and when
(`sign_in_end_answered`, `{end, at}`, a token payload key too), and an answer at least an hour
later (`AnswersApart`) that gives the same end within a minute (`EndsAgreeWithin`) says what is
left of the sign-in, so the earlier of the two is kept from then on. A fresh lifetime moves the end
as far as the answers lie apart, so it never agrees, and no end is kept; an answer that came sooner
leaves the held one for a later answer to be held against. Before, every sign-in made before ends
were kept had none until it was signed in again (this Mac's seven Claude sign-ins, so no warning a
week ahead would come). Nothing is guessed (Claude Code defaults a sign-in whose answer gave none
to 30 days; this does not), and none is ever inferred from a file's times: Windows and macOS keep a
file's creation time across a sign-in again.

### A sign-in the provider ended

A refresh the provider refused for good ends the sign-in (`devyre_refresh_outcome.go`): Claude's
"Refresh token expired" (`invalid_grant`), OpenAI's `refresh_token_expired`, `refresh_token_reused`
and `refresh_token_invalidated`, Claude's `account_on_hold`, and any other `invalid_grant` (a 429
is always a 429, whatever its body names). A 401 from either provider's token endpoint that names no
end of the token (an empty body, an edge proxy's page, OpenAI's `{"error":{"message":"Unauthorized"}}`)
is passing (`KindRejected`): tried again on the schedule of the rest, and its run of refusals, which
Anvil judges with the provider's other grants' (one in the same words on another of the provider's
accounts, or on the same account's sign-in on another computer, is the provider's incident and
offers no sign-in; one alone for six hours offers one), never the end of the sign-in. The credential is never refreshed again until its tokens change, its status says
`sign-in ended by the provider (time limit)` (or `refresh token reused`, `revoked`, `account on
hold`, `refresh token refused`), and its token file keeps `sign_in_ended` (why, the provider's
answer, when), so a restart sends the dead token neither. An access token that has not run out
keeps serving until it does (Claude refreshes four hours before an eight-hour token ends); one the
provider rejected, or that ran out, makes the credential unavailable at once. A new sign-in, or
another writer of the token file, brings new tokens and a new chance: the mark is a token payload
key, which a sign-in never keeps.

Before, an invalid grant was retried every 1 to 30 minutes for good: Machine's log has 1,090 such
replays of four dead Claude tokens over nine days, none of which ever worked.

Why every `invalid_grant` is terminal, not only the named ends: RFC 6749 §5.2 answers it for a
refresh token that is "invalid, expired, revoked … or was issued to another client", none of
which a replay of the same token can change. Claude Code 2.1.332, Anthropic's own client, marks
the refresh token dead and asks for `/login` on every 400 or 401 `invalid_grant`, whatever its
description; it records "Refresh token expired" alone as the sign-in's time limit, and names
"Refresh token not found or invalid" (a spent or revoked token), "No organization associated with
this token", "No account associated with this token" and `account_on_hold` as the others. Codex
0.162.1 ends the sign-in on every 401 from OpenAI's token endpoint, which the fork followed for
ChatGPT until round 18 of Anvil's convenience audit (F7): an incident at that endpoint answering
401 would have ended every ChatGPT account's sign-in on every computer at once. A 401 ends it now
only where its code names the token ended (`refresh_token_expired`, `_reused`, `_invalidated`, an
`invalid_grant`), as Claude Code reads Claude's. Within this router a refresh token
is never sent twice at once (a single flight a token and a lock a credential), so an
`invalid_grant` cannot be a race with itself; the one way it follows a refresh that worked is an
answer lost on the way back, after which the token is spent for good too. The status still
names which it was, for the log and for whoever reads the listing.

### Long-lived Claude tokens

`GET /v8/management/oauth/auth-url?provider=claude&long_lived=1` (with `redirect_port` or
`manual_redirect` as any Claude start, or neither) makes the sign-in Claude Code's long-lived
token, what `claude setup-token` makes, which Anvil's Claude accounts use since 2026-12-01: a
claude.ai sign-in ends about four weeks after it is made whatever its refreshes do. Read as text
in the bundle of Claude Code 2.1.296 (`@anthropic-ai/claude-agent-sdk` 0.3.296) and 2.1.334:

- The authorize URL is a login's with the scope `user:inference` alone (its `inferenceOnly`), and
  the token exchange appends `"expires_in":31536000` (its `LZ`, a year) to a login's body
  (`internal/auth/claude/devyre_long_lived.go`). The answer carries the token, its life, its
  scope and the account's and organization's ids and address. Claude Code then looks the profile
  up once with the new token (no roles lookup) and keeps nothing to refresh it with; so does the
  fork, which logs each such sign-in in one line (`claude long-lived token made`: its end, its life,
  its scope, whether a refresh token and the account came, whether the profile lookup answered and
  its error where it did not), never a token; the first reply of each long-lived token in a run
  says whether it carried the rate-limit headers its readings come from.
- A long-lived exchange Claude refuses goes on as a four-week sign-in: the same code exchanged
  again without the year, as a login exchanges it (`devyreFourWeeksAfterRefusal`). Refused means a
  4xx other than 429 that refuses the request itself, not its code (`answerKindOf`). The rest is no
  refusal of a long-lived token, and sends no second exchange (Anvil's round 5 attack on the
  fallback):
  - a 429, a 408 or a 5xx passes: the sign-in fails as `ErrExchangeTemporary` ("Claude could not
    answer the sign-in now"), nothing kept;
  - a refused code (a 400 or 401 with `invalid_grant`, read from the raw `error` field or
    Anthropic's nested error's type, or an invalid request whose words name the code, in the OAuth
    shape or Anthropic's own `invalid_request_error`, as Claude Code reads a pasted code it was
    refused) fails as before;
  - a 200 holds the token or may have spent the code: one whose token is under another key is read
    (`tokenAnswerOf`, the key logged), one without fails as `ErrNoTokenInAnswer` ("Claude's answer
    held no token"), and its code is never posted again.

  The four-week token has the scope the consent asked (`user:inference`), so it renews with that
  scope and reads as inference-only. Its file keeps why (`long_lived_refused`: when, Claude's
  status and words), listed as `sign_in.long_lived_refused`, and the refusal is logged with
  Claude's answer (`claude long-lived token refused: the sign-in goes on as a four-week one`). An
  answer of a short life with a refresh token is kept so too, its life as why. Where the refused
  exchange spent the code (the four-week one refused as a refused code), nothing is saved and the
  sign-in fails with "Claude refused a long-lived token".

  Either way the router keeps the refusal for the account, in the auth folder
  (`.devyre-long-lived-refusals`, sealed as the token files are, naming accounts by a digest of
  their address alone), across restarts: for a day its sign-ins of that account (the start's
  `for_account`, the 16 hex digits of the SHA-256 of the trimmed, lower-cased address, which Anvil
  sends for a named account) ask for four weeks with a login's scope, keeping the refusal as why;
  the first after the day asks for a long-lived token again, once. The refusal is kept for the
  account that came back alone, by its address; for the account the start named only where none
  came back (its code spent); and for none where the start named none (an account added): a
  refusal never makes another account's sign-in a four-week one (Anvil's round 7 attack on the
  sign-ins), and a start that names no account always asks for a long-lived token. A day: in it
  come the person's tries again, the rest of a renewal and the account's other consents here; the
  four-week sign-in's own renewal comes weeks later, so it asks for a long-lived token again. A
  long-lived token given lets go of the refusal.

  A start may say that Claude refused the long life to an earlier sign-in of the sequence it is a
  step of, that exchange spending its code (`long_life_refused`, opt-in, with or without
  `long_lived`; `devyreClaudeSignInKind`): Anvil's renewal of several accounts on several
  computers, whose other routers kept no refusal (Anvil's round 15 of the convenience audit, A/B's
  F1: each account's first step met the same refusal, its consent spent for nothing). It asks for
  four weeks at once with a login's scope, and its why is the account's own refusal where one is
  kept within the day, else a refusal of now (`at` alone), kept in the four-week sign-in's file
  where the account asked for came back, as for a refusal kept. It is never kept in the refusals'
  file: the sequence's word is for its own sign-ins, never the account's next ones here. Anvil
  sends it without `long_lived`, so a router before makes the four-week sign-in all the same.
- The token file has no refresh token (one the answer gave is kept as `revocation_token`, never
  spent), `setup_token: true` (the mark upstream's executor reads to look no profile up) and its
  `scope`, which a later sign-in never takes over (`IsAuthTokenPayloadKey`). Its end is the
  answer's, kept as the sign-in's (`refresh_token_expires_at`), listed in `sign_in` beside
  `long_lived: true` and `renews: false`. Nothing refreshes it (`shouldRefresh`,
  `nextRefreshCheckAt`, a wake's routes); past its end it is listed `ended` at its time limit.
- Its 401 is read as a refreshed token's: a passing refusal (`keepsSignIn`), retrying while held,
  refusing once the API refused it at two tries in a row at least ten minutes apart (the same
  token), cleared by a request that works. Since when the API has refused it is kept in its file
  once it is refusing (`api_refused_since`, `devyreNoteAPIRefusal`; one refusal alone is not kept)
  and listed (`sign_in.refused_since`, null for none, for every sign-in with an access token: null
  means a request worked since, where an older router lists no such field), so after a restart,
  which forgets the tries counted in memory, the listing still says refusing since then
  (`SignInListedStatusAcrossRestarts`) and its next refusal counts from then; routing tries it as
  before, and a request that works clears it. Only the API's words that it ended or was revoked end
  it (`devyreLongLivedRefusal`, a 401 or a 403, as Claude Code classes its server's denials:
  "OAuth token has been revoked", "OAuth access token has been revoked", "OAuth token has
  expired", an organization's or workspace's access revoked, the application deactivated), kept
  in the token file as any ended sign-in.
- The idle poller never reads its usage: Claude Code reads the usage (and the profile) only with
  `user:profile`. Its readings are its replies' headers.
- A refusal of a token the credential no longer holds (a renewal replaced it while the request was
  in flight) is never the credential's: the Claude executor notes in the request's context which
  token each refused request carried (`devyreNoteSentWith`, on every refusal's path, a fast
  request's too; `logging.NoteSentWith`), `MarkResult` takes it as `Result.SentWith`, and only the
  current token's refusal ends, counts or holds anything; a refusal that does not say which token
  it answers ends no sign-in. The token a new sign-in (or a carried one: "A long-lived token on
  every computer" below) replaced is kept in the new file (`replaced_tokens`) and ended once the
  requests sent with it are done, ten minutes after it was replaced at the soonest: one a carried
  token replaced, and one that may still serve another computer of the account (carried here, or
  given out from here), is held in the ledger instead ("A long-lived token on every computer"
  below, `held_tokens`) until the supervising app releases it; any other is due in ten minutes. A
  router stopped meanwhile ends it within a minute of its next start (the quota observer's tick,
  `devyreSettleReplacedTokens`). One whose end got no answer (none came, or a 429, a 408 or a 5xx:
  `claude.RevokeUnanswered`) is asked again after 5 and 15 minutes, an hour, 3 hours, then every
  6, for 7 days; one whose end an answer did not prove, or that got none for those 7 days, is
  listed as `replaced_token_left` (when) for 30 days, and Anvil says where to end it.
- A refusal of the account is the account's, not the request's (`devyre_account_hold.go`,
  `claudeAccountRefusal`): Claude refusing an inference-only token's account until its owner accepts
  the updated terms (a 400), or any OAuth account for its organization ("OAuth authentication is
  currently not allowed for this organization.", a 403; "This organization has been disabled.").
  Another credential takes the request, and the router holds this one whole, the models never asked
  of it too, ten minutes at a time for its terms (`termsHold`), thirty for its organization
  (`organizationHold`), listed as `terms_held` or `organization_held` with since when and its next
  try, until a request on it works. Anvil sends no turn to an account so listed, so at each hold's
  end the router asks itself (`devyre_account_hold_try.go`): one request of one token on the model
  the refusal came on, with the account's token, marked as any request's (`devyre_ask.go`). It
  works: the hold is let go, every model serves again with no restart, and the reply's headers are
  the account's reading. The refusal again: held on. Any other answer: held, and asked again at the
  next end on the cheapest model the account serves (a Haiku one). A try that finds the account
  turned off or signed out lets go of the hold: once it serves again, its next request asks. A
  hold's timer runs on the monotonic clock, which stops while a Mac sleeps, so the quota observer's
  minute tick also asks each hold due by the wall clock (`DevyreAskDueHolds`): after a wake, within
  a minute; a hold is never asked twice at once. For its terms, inference-only decides, not
  long-lived: a sign-in of that scope the router renews has no other way to ask either. A four-week
  sign-in's terms refusal stays the request's: Anvil asks such an account about its terms itself.
  Until 2026-12-29 a refusal for the organization held only the model it came on: an account Claude
  refused whatever it was asked was listed as fine for three days, each of its models tried and
  refused in turn, and Anvil, with no reply to read, showed it as one nobody had used yet. And until
  then a request that worked let go of the hold's record but of the one model it was for: the
  account's others stayed held until its next try.
- The answer decides the kind: a short life (under 30 days) with a refresh token is an ordinary
  sign-in that renews, asking for its granted scope (`RefreshTokensWithScope`), inference-only all
  the same (`InferenceOnly`: never polled, listed `inference_only`). An answer and a profile that
  name no account (its id and address) save nothing and fail the sign-in ("Sign-in named no
  account"), the token revoked.
- What the one profile lookup says of the plan is kept (`profile_plan`) and listed.
- `POST /v8/management/routing/quota-readings` takes a reading another computer took of the same
  inference-only account (`passed`; any other credential's the router reads itself), which the
  supervising app also passes again after a restart: the newer reading of each window wins, so every
  computer routes on the account's freshest, a window taken as read no later than it arrived. The first reply of a
  long-lived token in a run logs whether its rate-limit headers came.
- `POST /v8/management/routing/quota-readings/ask` with `{"auth_index":"<index>"}` asks for the first
  reading of an inference-only account (`DevyreAskReading`, `devyre_first_reading.go`). Such a token
  has no usage page, so an account no request reached has no reading, and `expiring-first` ranks it
  behind every account it can weigh: while another serves, no request reaches it, and it stays
  unread, its quota unused. The router sends one request of one token on the cheapest model the
  account serves, the next cheapest where the account does not have that one (404), marked as any
  request's, and the reply's headers are the reading. `200` with `status` `read` (the router holds a
  reading of a shared limit now, asked for or there already) or `unread` (the answer gave none), and
  `upstream_status` where something was asked and answered; `409` `not_asked` for an account the
  router reads otherwise, one turned off, signed out or held, and one a request of the router's own is
  on its way for; `404` for an unknown index. The supervising app decides when and which of the
  account's computers asks (Anvil's `firstReadings.ts`).
- `DELETE /v8/management/credentials?name=` of one asks `platform.claude.com/v1/oauth/token/revoke`
  (RFC 7009, where Claude Code's sign-out sends its refresh token; the body in that order:
  `token`, `token_type_hint`, `client_id`) for the kept refresh token and the token itself, and for
  each replaced token the file kept to end (a removal within ten minutes of a renewal), five
  seconds at most each, and answers `long_lived_token`: `ended` where, for every one of them, a revocation answered 200 and a
  count of a message's tokens (`/v1/messages/count_tokens`, the cheapest inference request, which
  this scope must be taken for and Claude Code asks with OAuth; it spends no usage), which took the
  token just before, refused it afterwards (a 200 alone proves nothing: RFC 7009 answers it for a
  token it holds invalid too; nor does a refusal of a token never taken), or which refused it just
  before in the words of a token ended (revoked or expired: another computer holding the same
  carried token ended it first, or claude.ai did), `left` otherwise. Claude
  Code never revokes a long-lived token itself (2.1.334 names `claude.ai/settings/claude-code` for
  it), so whether this ends one is known at the first real removal, from its log line
  (`revocation answered`, with each status).
- The count the carry's check and a revocation's proof ask (`claude.TokenCount`, registered by
  `internal/runtime/executor/devyre_token_count.go`) is asked on the cheapest model the account
  lists now (`claudeaccountmodels`, the list Anthropic answered for the credential the token is of:
  `ClaudeAuth.CountingFor`, the credential a carried token would replace or a revoked one was
  kept in), where it has none (a removed account, a list not answered yet) on the cheapest any of
  the router's Claude accounts lists, and on `claude-haiku-4-5` only after those, at most four
  models a count. Cheapest is by family, Haiku before Sonnet before Opus before a family whose
  price is not known, and the newest of a family first, the one least likely to be retired soon
  (`claudeaccountmodels.CheapestFirst`; a count spends no usage on any of them). A 404 is the
  model's answer, never the token's: the next model is asked; any other answer is the count's. Before
  (round 9 of Anvil's convenience audit, F5) it was asked on `claude-haiku-4-5` alone, the oldest
  model the accounts listed: once Anthropic retired it, every check would have read as unchecked
  (a newer token never replacing one that serves) and every removal as `left` (the person told to
  end on claude.ai a token that may have ended).

### A long-lived token on every computer

A long-lived Claude token has nothing to refresh, so one token can serve every computer of a
person's Anvil account, and a computer that joins it needs no consent of its own (Anvil's
DECISIONS.md, "Claude's long-lived tokens are carried to the account's computers", 2026-12-02).
The supervising app carries it, end to end over the account's own links, from the router that
holds it to the others (`internal/api/handlers/management/devyre_carry.go`):

- `GET /v8/management/credentials/carry?name=` gives out a long-lived token that serves: the token,
  its grant's revocation token, its ends, scope, the account's address and ids and the plan its
  lookup gave, and when it was made (`made_at`, its name among the computers: `signed_in_at`, kept
  by every Claude sign-in since, else a file's `last_refresh`, which nothing moves for such a
  token). It marks the file given out first (`carried_out`, a sign-in's own), under the cloud
  account `for` names (`carried_for`, every one it was given under). Never a sign-in that
  renews (409 `not_carried`): a four-week one, Claude's refused long life, every other provider's,
  whose refresh token two routers must never both spend. Never the credential's device identity,
  state or refusals.
- `POST /v8/management/credentials/carry` keeps one another computer made as this router's own
  sign-in keeps one: under the file name its identity and address make
  (`claude.CredentialFileName`, so it joins the account it is by identity; a legacy file of the
  account replaced as a sign-in replaces it; another name given is refused), sealed, marked
  `carried_in` under the cloud account the body's `for` names (`carried_for`), with this
  computer's own device identity (a fresh one where it held none) and the person's choices of it
  here (turned off). The newer sign-in wins: it is taken where the router
  lacks the account, holds a sign-in of it that renews or ended, or an older long-lived token
  (`carried`); the very token held is `held`; a newer one held here is kept (409 `newer_held`). Of
  two made at the same time (to the millisecond, or the second for a file that keeps only its
  `last_refresh`), the one of the greater digest is the newer (`coreauth.CarriedTokenNewer`), so
  every computer settles on one. Before it replaces a sign-in here that serves, the API is asked
  once whether it takes the carried token (`claude.CheckLongLivedToken`: a count of a message's
  tokens, no inference, on a model the account lists, as above), and only a 200 proves it works: one
  it ended is refused (409 `revoked` or `ended`), the app telling the computer that gave it; any
  other answer (a 429, which Anthropic's
  edge can give before it looks at the token, a 408, a 5xx, a refusal of the account for its terms)
  or none waits (503 `unchecked`), asked again later. Only an inference-only token of a named
  account that still serves is taken.
- Every token a carried one replaces, and a long-lived token that may serve on another computer of
  the account (carried here, or given out from here: `coreauth.SharedLongLived`) that a newer one
  replaces here, or whose account is removed here alone, or that this computer drops as it leaves
  the account, is held: in a ledger beside the token files (`.devyre-held-tokens`,
  `devyre_held_tokens.go`, sealed as they are), which outlives the token file, so no removal here
  ends a token another computer serves with, and no token a carried one replaced is ended before
  the carried one served here. Each is held for the cloud accounts its file was shared under, or
  the carry that replaced it was made under (`for`), and the app releases none held for an
  account it is not in. The listing says each (`held_tokens`: the file's name, which may be gone,
  `made_at`, `digest`, `held_at`, `due_at`, `for`, `released`, `removed`, `forget`, `left_at`;
  never a token). `POST /v8/management/credentials/carry/release` (`name`, `made_at`, `digest`)
  lets it be ended once no computer serves with it: ten minutes from its replacement at the
  soonest (a removal's at once), at the quota observer's tick; with `renew`, another computer still
  serves with it, and it is held another 30 days; with `end`, the account was removed from every
  computer, and it is ended at once, in the request. `POST /v8/management/credentials/carry/mark`
  (`name`, `made_at`, `digest`, `forget`, `for`) says which cloud account it is held for: `forget`,
  one the computer left, which the backstop drops, the entry and the token, never ending it (that
  account's computers end it by their own release), until a release or a mark without it; one of
  this computer's own never shared (neither `carried_in` nor `carried_out`) is released to end once
  due instead, as no other computer holds it to end it; `for` tags an entry an earlier build held
  for none. `POST /v8/management/credentials/carry/restore` (`name`, `made_at`, `digest`) puts the
  newest such held token back into its file where the carried token that replaced it ended before
  it served (409 `not_ended` otherwise, 404 `not_held`, as for one marked `forget`), the file's
  device identity, plan and kept replaced tokens kept. Held 30 days without
  a word at most, never ended at that backstop in the first hour of a run. One whose end got no
  answer is asked again as a replaced token is; one whose end an answer did not prove, or that got
  none for 7 days, is listed as left 30 days, its token let go of. A token a sign-in here replaced,
  never shared, is ended ten minutes after its replacement, as before. A replaced token the ledger
  cannot keep, or whose making is unknown, stays in the file (`replaced_tokens` `waits`) and still
  waits for its replacement to serve before the backstop ends it. While the ledger cannot be read,
  what it would hold goes to `.devyre-held-tokens-pending` beside it (sealed too), read again each
  minute and moved in once it reads; a damaged ledger, or one sealed with a key the router no
  longer has (a keychain reset), is set aside (`.damaged-<time>`), never written over, and a new
  one begun from what waited; one sealed while the router runs with no key waits for it.
- `POST /v8/management/credentials/carry/refused` (`name`, `made_at`, `digest`, `refusal`, `since`)
  tells the router what another computer holding the same token found: `revoked` or `ended` ends
  its sign-in here as the API's own words would (`DevyreEndCarried`), and `terms` holds it for its
  account's terms as a refusal here would, its try armed (`DevyreHoldTermsFrom`), unless a request
  on it worked here since. A token the credential no longer holds, or of another digest, is answered
  409 `another_token`.
- `DELETE /v8/management/credentials?name=` ends the file's token and the replaced ones it kept to
  end, never one the ledger holds (its account removed from every computer: the app ends those it
  holds for the cloud account it is in through `carry/release` `end`; `end_held=1` reads as a plain
  removal); with `hold_token=1` (removed here alone, or, as `keep_token=1` until 2026-12-03, dropped
  as the computer leaves the account) the file's token goes to the ledger where it was shared,
  recorded, and is ended otherwise, and the replaced ones it kept to end go to the ledger, ended
  once due (never while another computer may serve with one). An end that gets no answer is held in
  the ledger as released, asked again from five minutes on, and answered `held`; a ledger that
  cannot be read never fails the removal. The answer says `long_lived_token` `left`, `held` or
  `ended`, in that precedence.
- The listing says `sign_in.made_at`, `sign_in.digest` (16 hex of the token's SHA-256, which says
  nothing of it) and `sign_in.served_at` (when a request on it last worked in this run) for a
  long-lived token, `sign_in.carried_in` for one carried here, and `auth_files_sealed` where the
  token files are sealed at rest. Only such a router gives a token out or takes one (409
  `not_sealed` otherwise): a token carried to one that keeps its files in plaintext (run without a
  supervisor's key) would be kept less safely than where it came from. No line logs a token; each
  names the credential by its index alone.

### A refresh that failed in passing

Any other failure leaves the sign-in retrying (`state: retrying`, `next_try_at` in the listing):

| Why | Next try |
|---|---|
| The request never left (`unreachable`: DNS, dial, TLS handshake) | 10 s, doubling to 5 min |
| A 429 (`rate_limited`) | its Retry-After, at least a minute and at most an hour (a minute doubling with each further 429 where it says none); held by the provider's hold, its remainder |
| No readable answer (`lost`), a 5xx (`server_error`), a Cloudflare page or a proxy's 403 page (`blocked`), a 403 of the endpoint's own (`forbidden`), another 4xx (`rejected`: Claude's 401 without an `invalid_grant` among them) | 5 min |

A 429 whose Retry-After named the wait, or a refresh held by the hold of one that did, lists
until when the provider asked to be left alone (`sign_in.asked_until`, `SignInStatus.AskedUntil`,
from `tokenrefresh.Failure.Said`); where it named none, `next_try_at` is the router's own pause and
nothing says the provider asked for it (round 17 of Anvil's convenience audit, A2's review: Anvil
said "asked to wait until 10:42" of a time the provider never gave). Nor where it named more than
the hour the router holds a provider at most: that hour is the router's, and the provider's later
time is not when the next try comes (the review's second look: a Retry-After of two hours read
"asked to wait until" an hour ahead). The next try may still come sooner than `asked_until`: the
last try below.

A lost answer's token (`lost`: the provider may have spent it) is tried again while the provider
may still take it: within `tokenrefresh.LostAnswerTriesBy` (45 minutes) of the lost answer, its last
try two minutes before that, through any 429's hold on the provider (`WithLostAnswerEnds`), whatever
the failures after it asked. ChatGPT's server takes a spent refresh token again for about an hour,
by an OpenAI engineer's word in openai/codex#10332 (2026-02-01), which no documentation says; a
quarter of an hour short of that, for its "on the order of". Nothing is known of Claude's, where a
try in time costs nothing a later one would not. Before round 17 of Anvil's convenience audit (A3's
review), a 429 of an hour to the lost answer's try at 5 minutes put the next at about 65 minutes,
past ChatGPT's while. A lost answer a restart learns of (the journal, "An answer that never landed"
below) is tried at the first refresh pass, due or not, its while counted from when the refresh was
first sent with its token (the entry's `sent`; the start, for a journal from a router before), and
kept as a lost answer on the wire is (`restoreLostAnswers`; the review's second look: the start
marked it lost and did nothing more).

The access token serves while it runs, and its last try comes two minutes before it runs out
(`nextTryBeforeEnd`), through any 429's hold on the provider; refused there too, a 429's wait then
stands, and the sign-in stays retrying, never ended. Once it has run out the credential is
unavailable meanwhile, with the status `refresh retrying (<why>)`; before,
that read `token expired`, which Anvil showed as "Sign in again" while the router tried again by
itself. A refresh that works clears it and logs how long it lasted.

A refusal of the endpoint's own that names no end (`forbidden`, `rejected`; never a 408 or a 429:
`tokenrefresh.Kind.Refuses`) does not pass by itself where it comes again and again (round 14 of
Anvil's convenience audit, A/B's F2: such a sign-in read "Reconnecting" for good, its sessions
waiting with no sign-in offered). So the credential keeps the run of its refreshes' refusals that
said the same (`refresh_refused`, `devyre_refresh_refused.go`): its first and latest refusals
(`since`, `last`), the 4xx the latest gave (`status`), and a digest of the OAuth error they
carried (`refusal`: its code, so a description that carries a request's own id or a time never
starts it again; never the words, which may name an organization; "" for none, a description
with no code included, round 14's second review), in its token
file, written as the run starts, its words or its 4xx change, and at most every 15 minutes as the
same refusal comes again, so the run goes on across restarts, and lists it
(`sign_in.refresh_refused`). Its words name it, whatever 4xx carries them: a 400, a 401 and a 403
of the same words are one run, and so are wordless ones whatever their status (the review of round
14: two 4xx codes taking turns started it again at every try). An answer that refuses nothing (a
5xx, a 429, a 408, Cloudflare's page or a proxy's) or none at all leaves the run as it was; a refusal in other
words starts it again; a refresh that works, a sign-in that ends, or new tokens (a new sign-in takes
none of it) forget it. Anvil offers a new sign-in once the run's first and latest refusals are six
hours apart with the access token run out, as it does for a token the API keeps refusing: one
stray refusal and hours of no answer after it (a sleep, a network down, a 5xx) is no run of hours.
The router goes on trying every five minutes all the same.

After a wake the refreshes due wait for the network (`devyre_wake.go`): a pass of the refresh
loop more than two minutes later than its 30-second timer allows, by the monotonic or the wall
clock, means the computer slept. A refresh at once would fail before it left at best (tried again
in 10 s), and at worst leave on a half-up link whose answer is lost, which may spend the token.
The wait ends as soon as the way out of a refresh takes a TCP connection, looked at every second
(`devyre_network.go`), and after 20 s whatever the look says. The look dials only what a refresh
would: the token endpoint (`platform.claude.com`, `auth.openai.com`) of each provider with a
credential the loop renews, or the proxy that credential's refreshes go through (its own
`proxy_url`, else the configured one), worked out at each look so a sign-in or a reload counts at
once; with no such credential it dials nothing. Before the look, it was a fixed 20 s after every
overnight sleep, with every Claude token run out; until 2026-11-27 the look dialed both providers'
endpoints wherever only one had accounts. A start waits the same way (2026-12-01, round 4 of
Anvil's convenience audit, F6): the loop's first pass with refreshes due holds them for the same
look, 20 s at most (`noteFirstDue`), once a loop, so a computer that starts after days off, every
credential due at once and its Wi-Fi or VPN not up yet, sends none of them before the network
answers. Only where the network can be looked at (`SetNetworkProbe`, which the service sets before
the loop starts): with no gap to say it went away, a start holds nothing on a guess.

The v8 listing's `sign_in`, on every credential (`{}` with nothing to say, so a reader knows the
router says it), says all of it: `state` (`retrying`, `refusing` or `ended`, absent while fine),
`reason`, `answer`, `since`, `next_try_at`, `access_expires_at`, `renews` (whether the router renews
the access token by itself: an OAuth credential with a refresh token whose sign-in has not ended)
and `ends_at`.

An access token the provider's API refused (a 401) while the refreshes are fine is listed as
retrying too (`SignInListedStatusOf`, reason `unauthorized`, `next_try_at` the router's next try of
it): upstream holds the credential 30 minutes, the whole of it or every model it was refused for,
refreshes it before it tries it again, and it serves once the API takes it. A 401 for one model
beside another that serves holds that model alone, and is not listed. Before (2026-12-01, round 4 of
Anvil's convenience audit, F1), it was listed as nothing at all with the status `unauthorized`,
which Anvil read as signed out ("Sign in again", pushed to the phones) though nothing of the sign-in
had ended: a provider's incident would have said it of every account on every computer at once.

The router's own decisions read it the same way (`devyreAPIRefusalHold`, the attack on that round):
a request every account of which is held so, or at a limit, or out for good, is refused as
reconnecting (`accounts_reconnecting`, Retry-After at the first next try), the turn that met the 401
itself ends so, and a model lookup's 401 meanwhile leaves the account's list as it was. Before, they
read it as signed out: the turn ended as a refused sign-in, the next ones within the 30 minutes as
a server error, and a lookup counted the account as serving no models.

One the router keeps meeting has a state of its own: once the API refused a just-refreshed token at
two tries in a row (`apiRefusals`, tries at least 10 minutes apart, each on a token other than the
last one refused), it is listed as `refusing` (reason `unauthorized`, the API's answer at most 200
bytes cut between characters, `since` its first refusal, `next_try_at` while it is held), held or
not, a refresh between included, until a request on it works (in memory: a restart tries it
afresh). A refresh lifts the hold so the next try can be made, and once listed it the refusal
stayed listed only while held: each refresh, every few hours, read as signed in again and woke the
waiting sessions until the next 401 (the attack on round 4's next fixes). What the refusal held is
noted as each result is applied (`devyreNoteAPIRefusalHeld`): the credential as a whole, never one
model of it beside others that serve. It stays a passing refusal
in every decision above, tried again at each next try, its token refreshed first. It never ends the
sign-in: the round that listed it as ended after two tries (`api_refused`, never released) made a
provider's incident that outlasts the 30-minute hold a sign-out of every account, with nothing to
clear it but a request the app no longer sent. Only the provider's own answer to a refresh ends a
sign-in.

**A read the API refuses** (`devyre_read_refusal.go`; round 9 of Anvil's convenience audit,
X-A1, and round 10, A/B's F3). An account's own reads carry its access token as a request does: its
usage, usage resets and profile through `api-call` (`APICall`, and the idle quota poller's
`pollUsage`), and its model catalog (the Claude and Codex learners, `devyreLookUp`). Before, only a
request's 401 renewed a token (`tryRefreshAfterUnauthorized`): on 2026-12-04 chatgpt.com refused an
account's token on every read for hours (its resets asked for every 2 minutes, its catalog every few
minutes) while nothing renewed it. A read's 401 on a token that has not run out renews it once
(`Manager.RenewForRead`: the one another renewal put in place meanwhile, else a refresh now, once a
hold of reads: no read renews it again before a read has worked, `readRenewalSpent`; a renewal
that failed in passing, a 5xx, a 429 or no answer at all, spends nothing, `readRenewalAnswered`)
and is made again with the renewed token. Round 10 allowed one in six hours for reads; through a refusal that
lasted days that spent a single-use refresh token four times a day, each a chance to lose an answer,
where the first renewal had shown a new token changes nothing (round 12 of Anvil's convenience
audit, A/B's F4). That once-a-hold mark is kept in the token file (`read_renewed_at`,
`MetadataReadRenewedAt`), as `api_refused_since` is, and a read that works clears it there: until
round 13 (A/B's F3) it was in memory, and every restart through a refusal that lasted days spent
another single-use refresh token. A request's own 401 renews it on its own path, as before. A 401 again
is the API refusing the account's reads (`NoteReadRefused`): its reads with that token are held, 2
minutes after the first refusal, doubled with each read refused after a hold's end, up to an hour.
The hold keeps the API's words, its error's code and message and nothing else of the body, which can
carry the account's details (`logging.RefusalWords`, through `SafeDiagnosticForLog`: "token_revoked:
Your authentication token has been revoked."), for a usage read and a model lookup alike (the
executors' `DevyreModelListRefused.Words`, `devyreListWords`); its line says them. Before round 16
of Anvil's convenience audit (A6, A9) a lookup's refusal kept its status alone, and the hold said
"unauthorized" of a token OpenAI said was revoked.
While they are held, a GET through `api-call` made with the credential's own token is answered at
once with the refusal (401, `{"error":{"code":"reads_held",…}}`, `Retry-After` at the hold's end:
`devyreReadHeld`), the idle quota poller passes it by (`ReadsHeld`), and so do the learners'
lookups (`devyreLookUp` answers a `devyreReadsHeld` and asks nothing): the first after a hold's end
asks again, and frees them where it works. The Codex and Claude learners say each hold once ("its
catalog lookups wait with them until …", "its lookups wait with them until …"), and a credential
they had no answer for counts as answered, its catalog standing (round 11 of Anvil's convenience
audit, F9: a refused ChatGPT token's catalog was asked every 15 minutes through every hold, a warning
each time, 96 a day; round 12, A/B's F2: Claude's kept such a credential pending, Claude's lists not
known all launch). Its requests go on: round 9 took the read's 401
as a request's (`MarkResult`, the credential held 30 minutes, listed `retrying` then `refusing`),
so a read's refusal alone kept every request off an account whose inference may still have
worked, and each hold's end renewed its refresh token again, about 48 times a day. Now only a
request's own 401 holds the credential and is listed: a request proves a refusal before routing
skips the account. A read that works on the token the credential holds ends its reads' hold
(`NoteReadAnswered`); it says nothing of a request's refusal, which a request that works ends. Only
the token endpoint's own answer to a renewal ends a sign-in (a revoked ChatGPT sign-in's 401
there). A token that ran out says nothing by its 401: the refresh loop renews it on its schedule
(after a start or a wake once the network answers), and no read renews it ahead of that, as at a
start on 2026-11-27, whose Claude lookups met 401s on tokens renewed a second later. Nor does an
inference-only token's (a long-lived one's above all): a read may be outside its scope, and its
requests alone judge it, as before. While a request's refusal holds the credential, a read renews
nothing (its next try renews it), and a call made with another token than the credential's own
(`api-call` with a token of its own) says nothing of it.

The listing says what its reads meet (round 11 of Anvil's convenience audit): since when the API
has refused its reads with the token it holds, held now or not, until a read works on it
(`sign_in.reads_refused_since`, `ReadsRefusedSince`: a supervising app then says how old the
account's reading is, F5), and when a read last worked on that token after the last request the API
refused (`sign_in.read_works_at`, `ReadWorksAt`: the API takes the token again, whatever requests
last met; a supervising app withdraws a sign-in it offered for a token refused for hours, A1), and
when a read renewed its token in this hold of reads (`sign_in.read_renewed_at`, kept until a read
works: a read refusal listed with it outlasted a renewal, which a supervising app counts toward the
hours before it offers a sign-in once a request is refused too; round 13, A/B's F8). The
requests' hold still ends at the next request that works.

**An answer that never landed** (`devyre_refresh_journal.go`, round 4's A3). A refresh token is
single use, so a router that ends while a refresh is on the wire, or before its answer's save
lands, leaves the spent token on disk, and the next refresh meets an invalid grant: a sign-out that
looked random. Each refresh is journaled before it is sent (`.devyre-refreshes` in the auth folder,
written whole, synced and renamed into place, naming credentials by their index alone) and leaves
the journal once its tokens are on disk (a save with another refresh token, or the refresh's own
save), or once it failed in a way that spent nothing. What a router finds there as it starts is an
answer lost; so is one lost on the wire in this run (`lost`). A lost answer stays known through
refreshes that fail in passing or never get out (a start whose network is not up yet), until one is
answered, and one a start finds is tried at once, within the while the provider may still take its
token, counted from when the entry says it was first sent (`sent`; `restoreLostAnswers`, round 17 of
Anvil's convenience audit, A3's review); an entry kept for another refresh token than the file's is stale (its answer landed, the
router ended before the entry went) and is no lost answer. The sign-in that then ends keeps the
cause in its token file and lists it (`sign_in.cause` `answer_lost`, beside its `reason`, which
still says what the provider answered and whether the last access token serves on), unless it
ended at the provider's own time limit, which would have ended it all the same.

An answer that arrived is journaled too, before its save is asked for (`journalAnswered`; round 8
of Anvil's convenience audit, A3's F5): its tokens and the refresh tokens it replaces, until a save
of the credential lands. Before, a save that kept failing (a locked token file, a full disk) held
the rotated tokens in memory alone, and a crash or a kill meanwhile lost the sign-in. A router that
starts puts each such answer back in its credential where the token file still holds a refresh
token the answer replaced, logs it (`step` `restore`), and saves it as a refresh's save is, tried
again until it lands; the refresh it answered is then no lost answer. A file that holds the answer's
own tokens, or another sign-in's, keeps them, and the answer goes. Answers are kept only while the
auth files are sealed: the journal is then sealed as they are (`authseal.WriteFile`, its name bound
in); a router without a key keeps digests alone, as before.

A refresh whose entry cannot be written (a full disk, a folder that may not be written) is not
sent while its access token has time (`journalBeforeSend`; round 16 of Anvil's convenience audit,
A3): before, `journalBegin` had no failure and the journal's write only warned, so on a full disk
the single-use refresh token was spent with the new one in memory alone, and a crash lost the
sign-in. The entry goes back as it was, the credential serves on (its sign-in as it was), and its
refresh is tried again a second on, doubling to a minute (the journal written first each time),
never past its last moment, two minutes before its access token ends (`tokenrefresh.LastTryLead`),
or before the while for a lost answer's token ends where that comes first: the moments a 429's hold
lets it through at (`refreshEnds`; round 17 of Anvil's convenience audit, A3's review: an answer
lost 43 minutes before, three hours left on the access token, waited the three hours).
Meanwhile the listing says why, as for a save that keeps failing (`sign_in.save_pending` with
`disk_full`, `denied`, `locked` or `failed`: `PendingSaveOf`), which a supervising app shows on the
account ("Can't save its sign-in: the disk is full"), until the journal writes again (the refresh's
next try, or a save of the credential that lands and finds the journal writable: a token file's
save alone says nothing of a journal that fails on its own, denied or locked, and ending the hold
there would start its since again at each save, so an app that says it after a minute never
would), the refresh goes, or the credential is signed in again or removed. At its last
moment, with no access token that runs (none known, or one run out), or with one a request just
had refused (`tryRefreshAfterUnauthorized`: the provider took it no more before its time, and the
account would fail every request until the disk has room; the review of round 16), it goes
unjournaled, said in the log (`step` `journal`) with why: a crash before its answer is saved then
loses the sign-in, where holding it on would leave the account out. A read's renewal of a refused
token keeps holding: a read may be refused where requests are served. Held, it says nothing of the
sign-in (`ErrRefreshUnjournaled`, never sent, `tokenrefresh.ErrNotSent`).

### Refreshes spread out

A credential is due at its access token's expiry less its provider's lead: Claude's 4 h of an 8 h
token, ChatGPT's 24 h. A start or a wake makes every credential that came due meanwhile due at
once, and each refresh then set the next one a lead before its new expiry, so they stayed in step
for good: this Mac's six Claude accounts were rewritten in the same second, every four hours, from
2026-11-24 to 11-26, and one network blip, stop or 429 met them all.

Now each credential comes due a stable offset into its lead (`devyre_refresh_spread.go`, from its
file name, under half the lead: Claude's between 4 and 2 h before the expiry), so their periods
differ and they drift apart after one round together. Claude keeps its 4 h lead: even the latest
offset leaves 2 h of the token for a refresh that fails to be tried again (at most 5 minutes
apart), so nothing argued for another. At most two refreshes of a provider go out at once, and a
429 holds the provider's next ones until its Retry-After (`tokenrefresh`).

### The log says why a sign-in changed

Every failed refresh names its credential (never a token): `token refresh of <provider> <index>,
attempt N, failed: <answer>` at warn, per request sent. Every change of how a sign-in stands is
logged at info, with the credential, the step (`refresh`, `save`, `shutdown`), why, the provider's
answer and the next try: into and out of `retrying` and `ended`, and when an answer moves the end
of a sign-in. Every refresh that gave new tokens says so at info too (2026-11-28, `logRefreshed`):
"sign-in of <provider> <index> refreshed, next due <time>", with its access token's end
(`access_expires_at`), the end its answer gave (`answered_end`, how an end is learned above) and the
end kept (`ends_at`); before, a routine refresh left only the watcher's "auth file changed" at
info. A save that failed and then landed, one still unsaved at shutdown, a refresh abandoned by a
shutdown, tokens dropped or carried over are each a line of their own. Each of these sign-in lines
names the credential by its provider and index alone (`auth_index`, a hash of its file's path:
`signInLogFields`, `signInName`, `Auth.SignInIndex`), never by its ID, the token file's name, which
holds the account's address (2026-11-28, the attack on round 4 of Anvil's convenience audit:
`credential` and the words of every sign-in line carried it). Anvil's server logs the same index
beside its own id for the account (`authIndex`), so the two logs read together and neither names an
address.

### The log names no address

A token file is named for its account's address (`claude-<8 hex>-<address>.json`,
`codex-<hash>-<address>-<plan>.json`) and its name is the credential's ID, so the upstream's lines
named it everywhere: the watcher's "auth file changed" on every save, the session-affinity
bindings, the conductor's and quota's `auth_file=`, the account models', the routing focus', a
persist that failed and the path in its wrapped error (2026-11-28, the attack on round 5 of
Anvil's convenience audit: 343 lines in a day and a half on its Mac). The names stay (Anvil's
account ids are hashes of them), and every line leaves them out where it passes:
`LogFormatter.Format` writes it through `logging.Redact` (`internal/logging/devyre_redact.go`), at
every level, debug included. The conductor keeps the mapping as it loads and unloads credentials
(`sdk/cliproxy/auth/devyre_log_names.go`: `nameInLog` at Register, Update and Load, `unnameInLog`
at Remove and a Load without it): each name of a credential backed by a file (its ID, its file's
name and path, each address in them, its label, its attributes and its file's fields) becomes its
label, `<provider> <auth_index>` as the sign-in lines name it, in every form a line carries it
(lower-cased as Windows IDs are, with forward slashes, quoted, URL-escaped). A credential that
unloaded keeps its label for the lines about it that follow, until 256 others have gone since; a
name two credentials share (one address signed in to two providers) names neither. Any address
left (a new sign-in's first watcher line, a file deleted before this run named in an error)
becomes `<address>`; a domain ends in letters, so a module's version (`name@v1.2.3`) is none. A
bare word or a name under six characters is never replaced. What the router's CLI prints to its
standard output (a sign-in's "Saving credentials to <path>") is not a log line: Anvil keeps that
output in its `router.log` and writes it without an address there.

The routine per-request lines moved to debug: an access line of a request answered below 400, and
a session-affinity cache hit or fallback cache hit. At info they were nine lines in ten, so the
log's 20 MB cap kept about two days. Measured on this Mac's own log (2026-11-24 to 11-26, 107,173
lines), the same traffic writes 0.9 MB a day instead of 8.7 (1.75 MB instead of 16 on its busiest
day, every account at a limit, when each refused request still says why at warn): the cap keeps
about 22 days, 11 at that rate, instead of 2.3 and 1.3.

### No refresh is lost

Once a refresh has been answered, the refresh token it sent is spent and the answer's tokens are
the only ones left. So:

- The rotated tokens are saved before anything else. Claude's profile lookup, which ran inside the
  refresh and held them off disk for another round trip, runs after the save (`AfterRefresh`), and
  what it changes is merged then.
- The save outlives the refresh's caller: a request that went away, or the refresh loop stopping
  at shutdown, no longer leaves the answer unsaved.
- A credential registered again while it refreshed (the watcher's remove and add of its file)
  that still holds the spent refresh token takes the new tokens. Upstream dropped them as a stale
  registration and kept the dead token, in memory and on disk. One whose tokens were replaced
  meanwhile (a new sign-in) keeps its own: the refresh's are dropped, and the log says so.
- A shutdown waits for the refreshes in flight, up to 2 s (`RefreshDrainWait`), then flushes the
  unsaved credentials, right after it stops the refresh loop and before the API server's stop,
  which waits for the requests streaming; it flushes once more at the end. Anvil's supervisor gives
  the router 3 s to stop, within the server's own 5 s stop budget, and so does a restart now.
  Before, a shutdown cancelled the refresh loop and returned in microseconds with a refresh on the
  wire, and the process exited before its answer was saved. One still in flight after the wait is
  named in the log as abandoned (its token spent only if its request reached the provider).
- Before a planned stop (the lifeline's `shutdown planned`: an update's restart, a quit) no refresh
  starts from that line on, the refresh loop's and a request's alike (`coreauth.PlanStop`; a
  refresh asked for then fails as `ErrStopping`, never sent, `tokenrefresh.ErrNotSent`), and the
  shutdown waits for those in flight up to their own limit (`PlannedRefreshDrainWait`: a refresh's
  30 s and a second for its save; `DrainWait`). It lets go of its port first (`DevyreCloseListeners`:
  the connections open kept, the requests on them going on), so a server started meanwhile takes
  the port it had rather than moving to another. Where refreshes are in flight
  (`RefreshesInFlight`), its lock file says until when it drains (`draining_until`,
  `Lock.Draining`), taken back once they ended (`Lock.Drained`); with none it says nothing, and what
  is left of its stop is waited for no longer than any other holder's. A router started meanwhile
  waits for a drain that long and a poll more, past its own 15 s, then gives up on one that still
  holds the folder; an end further ahead than the longest drain (`authdir.LongestDrain`, a clock set
  back since) is not believed, so a stale holder never keeps a new router past its supervisor's
  readiness limit. Anvil's supervisor leaves a router that says it drains to finish after its own
  stop (it is detached: its server's exit does not end it), and ends one that says nothing. The
  shutdown's context is a planned stop's drain longer, so the steps after it do not run on an ended
  one. An unplanned stop (the plain `shutdown` line, stdin's end, a supervisor's restart of a router
  that stalled) keeps the 2 s. Round 15 of Anvil's convenience audit, A/B's F6 and its review: a
  restart for an update gave a slow refresh the 2 s, and cut it on the wire.
- A save that fails is tried again, after 1 s doubling to a minute, until one lands, which the log
  says; the service tries every one still unsaved once more as it stops. Before, a failed save
  was one warning, and the file kept the spent refresh token until its next write, four hours later
  at best: a restart meanwhile (several a day on the Preview channel) loaded the dead token. While
  one keeps failing, the v8 listing says so on its credential (`sign_in.save_pending`: `since`,
  `tries`, and `reason` of the last failure, `disk_full`, `denied`, `locked` or `failed`;
  `Manager.PendingSaveOf`), and Anvil shows it on the account's row (round 9 of its convenience
  audit, F6: a full disk, which stops the refresh journal too, was said in the log alone).
- One router at a time refreshes a folder's credentials: the service holds an exclusive lock on
  `.router.lock` in its auth folder while it runs (`internal/authdir`), and a second one waits up to
  15 s for it, then does not start and exits 1, so its supervisor sees a failure. Where the
  folder's filesystem takes no lock (`ENOTSUP`, `EOPNOTSUPP`, `ENOSYS`, `ENOLCK`, Windows'
  `ERROR_NOT_SUPPORTED` and its kin) it says so and runs without one, as before; its `/v8`
  credentials listing then says `auth_folder_unlocked: true`, which Anvil says where the accounts
  are (its round 5 audit, A4: the log alone said it). The hold lasts
  until the process has stopped writing token files: the API server's stop, which waits for the
  requests still streaming, saves their results, so a router that let go earlier could write a
  spent token over its successor's. Anvil's supervisor restarts a router on a moved port while the
  old one may still be exiting; both refreshing a credential that came due would spend its token
  twice, and one of them would get `invalid_grant`.
- The holder says who it is in `.router.lock` (`authdir.Holder`, 2026-12-04, round 8 of Anvil's
  convenience audit, A4's F7): its pid, the pid of the process that started it (its supervising
  server), its program's path and since when, after the file's first byte, which the lock covers
  on Windows; it clears them as it lets go. A router that gives up waiting names the holder in its
  error (`another router holds the auth folder: pid …`) and exits 75 (`authdir.ExitHeld`), any
  other failed start 1. A router whose server crashed and that
  then hung held the folder for good, unnamed: every router after it waited, failed and was started
  again. Anvil's supervisor reads the record once a start fails (`authdir.ReadHolder`'s format) and
  ends a holder whose server is gone, or says what holds the folder.
- The folder is synced after each rename (2026-11-28, `syncDir`, `internal/authseal`): without it,
  a crash or a power cut right after a save could leave the folder naming the old file, and the
  refresh token the provider already replaced would be sent again and refused for good. A file
  system that cannot sync a folder (`EINVAL`, `ENOTSUP`) is left as it is; Windows gives no folder
  to flush and journals the rename (NTFS), so it does nothing more there.
- On Windows a rename over a file that a handle holds open without sharing its deletion fails, as
  Go's `os.Open` opens it; the replace tried again for about 1.7 s, then the save failed. Every
  read of an auth file goes through `authseal.ReadFile`, which now opens it sharing its deletion
  (`openShared`), so the router's own readers (the watcher, the store, a load, the management
  routes) never hold a rename up. Another process's handle (an antivirus scan) still can: the
  replace still tries again, and a save that fails is tried again later (above).
- The save watermark, which keeps an older state from overwriting a newer one, is the last write
  that landed. Upstream moved it for every save asked for, the watcher's skipped ones included, so
  a refresh's save that came after a watcher update was dropped without a word. A skipped save now
  only says which refresh token the newest state holds: an older save that would put back another
  one (a refresh finishing beside a new sign-in) is still dropped.
- The watcher reading back a file that holds a refresh token this router has spent (its save had
  not landed yet) no longer puts the dead token back in memory: the credential keeps its newer
  tokens and writes them again.

### A sign-in replaces the account's earlier files

A ChatGPT account's file is named for its workspace, its address and its plan
(`codex-<hash>-<address>-<plan>.json`, the hash the first 8 hex digits of the SHA-256 of the ID
token's `chatgpt_account_id`). An account whose plan changed (pro to prolite) was saved by its next
sign-in under the new plan's name, and its file under the earlier plan stayed beside it: a second
credential of the one account, whose sign-in ended as OpenAI rotated its refresh token, listed
signed out for good (2026-12-10, a `-pro` file beside the `-prolite` one). No sign-in healed it,
as each writes the plan's new name. Upstream replaced only a Claude seat's file under its legacy
name, with a copy of that step in each save.

Both saves of a sign-in now go through one step (`sdk/auth/devyre_earlier_files.go`): the management
routes' `saveTokenRecord`, which Codex's OAuth route ends in, and `Manager.Login`, which the CLI's
sign-in and the device flow end in. `TakeEarlierFiles` finds the account's files under other names
with its provider's finder (Claude's `FindMatchingLegacyCredential`, unchanged, and ChatGPT's
`codex.FindEarlierCredentials`) and merges each one's settings into the new record, the newest file
first, as a sign-in merges its own file's (`MergeExistingAuthMetadata`: a key the record lacks,
never a token or the earlier sign-in's end). `RemoveEarlierFiles` removes them once the record is
saved, and none when nothing was saved; a removal that fails leaves the new file saved and fails
the sign-in, which says so. A provider whose names can change between sign-ins of one account adds
its finder to `earlierFilesFinders`.

A ChatGPT file is the account's when it is a ChatGPT credential of the same address (its `email`,
trimmed, in any case), under a name a sign-in of that address writes, and of the same workspace for
certain: its name carries the workspace's hash or its `account_id` is the workspace's ID, and
neither names another. A legacy name of the address alone (`codex-<address>[-<plan>].json`) is the
account's only by its `account_id`. The address alone never is (one address in two workspaces is
two accounts), nor is the new record's own file, nor a name a person gave a file. The new record
must itself be named as a sign-in names it, for its address and the hash of its account ID (its
`account_id`, its storage's or its ID token's).

## Routing and quota readings

With `routing.strategy: expiring-first` (the deploy template's setting), CPA places a new session on the credential whose quota would be lost soonest, among the credentials that can carry it:

- **Urgency** is the remaining percent of a credential's longest window, Claude's 7-day limit, divided by the hours until that window resets. The highest urgency is picked; equal urgencies take turns.
- **Gates.** A credential is skipped while a window that applies to the request has at most `gate-remaining-percent` (2) left and has not reset: the 5-hour window, the 7-day window, or a window scoped to the requested model family. When every credential is gated, the one whose gates reset first is picked, and upstream 429s and cooldowns take over. A window that gated holds its credential until a newer reading of it leaves more than the gate and 3 points (`GateHoldMargin`), or its period resets ("A gated window holds until it clears" below).
- **Headroom.** A usable credential has headroom while its short windows (Claude's 5-hour window, Codex's primary window) have more than `headroom-short-percent` (20) left, and its long windows (the 7-day window) and the window scoped to the requested model family more than `headroom-long-percent` (5). A window whose reset is unknown or already passed does not count, and a credential without readings has headroom. A threshold at or below `gate-remaining-percent` turns its check off. Headroom comes before urgency because a session that starts on an account about to run out moves soon after, and a move rewrites the session's whole context into the next account's cache at the 1-hour write price, 40 times the read price. Under several max-effort Opus sessions a fresh 5-hour window lasted about 45 minutes.
- **Placement order.** A usable [focus](#focus) takes every request it can serve. Otherwise a new session goes to the first of these pools that is not empty: credentials with headroom and a known urgency, highest first; credentials with headroom but no urgency, mostly those without readings, taking turns; credentials without headroom, highest urgency first; and gated credentials, earliest gate reset first.
- **Credentials without readings** therefore come after the ones with readings and headroom. They get readings from their own traffic (response headers), from the panel or the T3 hub reading their usage, or from the idle poller (on by default with `expiring-first`). The poller checks every minute. It polls one Claude credential at a time, at least 10 minutes after any Claude usage call, so three new accounts all have readings about 20 minutes after a start; after that it re-polls a Claude credential once its weekly reading is 30 minutes old. Codex credentials are polled once their reading is 5 minutes old.
- **Session affinity.** A thread stays on the credential it started on, because the prompt cache is per account. It moves only when that credential becomes unavailable (cooldown, disabled, removed), the binding expires after an hour, or a [focus](#focus) takes it, never for urgency or headroom. Expiring-first only places new threads and failed-over ones.
- **Failover.** A failover keeps the placement order, but inside the two headroom pools it ranks by stay power first: the lowest remaining percent of the credential's short windows (100 when none is known) divided by one plus its active bindings for the same provider and model, a binding being active when its session made a request in the last 15 minutes; then urgency, then turns. When an account runs out, every session on it fails over within seconds. Ranked by urgency alone they all landed on the same account, which then ran out too, and they all moved again: 66 of 135 moves in two days of traffic were second moves within 5 hours. By stay power they spread over the accounts that can carry them.
- **Subagents.** A fork reads its parent's cached prefix, so its first request still takes its parent's credential while that credential is available (`session-affinity-subagents`). A subagent that says it is not a fork starts a fresh context with nothing of its parent's cache to reuse: it takes its parent's credential only while that credential has headroom for the request, and is otherwise placed like a new session, with the info line `session-affinity: subagent left its parent's auth without headroom | ... agent=<type> ...`. Subagents, with contexts of up to 950k tokens, made 85 of the 135 moves in the sample. Claude Code says which is which only to a gateway that asks for it: with `CLAUDE_CODE_GATEWAY_HINT_HEADERS=1` (Anvil sets it for its routed sessions) a subagent's request names its type in `X-Claude-Code-Agent-Type`, `fork` for a fork; without it, a fork and any other subagent send the same headers (`X-Claude-Code-Agent-Id` alone; CLI 2.1.296 and 2.1.304). A subagent that names no type may be a fork, so it takes its parent's credential as before: moving a fork rewrites its parent's whole context on another account, while staying costs a move only if the credential then runs out. Before the agent type was read, every Claude Code fork counted as a subagent of another kind and left a parent short of headroom, writing its whole context again.
- **The retry after a 429 is a failover.** A 429 on the bound credential removes the binding before the request is retried on another credential, as upstream does, so the retry used to be placed like a brand-new session. The selector now remembers each binding a credential failure removed until it would have expired, and the session's next pick, that retry included, is its failover. The sessions of a removed credential fail over the same way.
- **A transient failure keeps the session.** A request whose session already had its binding (its own, or the parent's binding a fork reads the cached prefix of) retries that credential when it fails transiently before anything reached the client: HTTP 500, 502, 503, 504 or 529 (Anthropic's overloaded), or a transport failure such as a reset, a DNS or TLS failure, or `server closed idle connection`. It waits half a second, then one more second, so at most two retries; the failed attempts count in the credential's statistics but put it in no cooldown and leave the binding alone. These failures are not the credential's fault, so another account does not improve the odds, yet in the sample two 502 pages from Anthropic's edge and one closed idle connection each moved a session to another account, which then wrote the whole context into its cache. Unchanged: a credential's own failures (401, 403, a 429 with its cooldown) fail the session over at once, a credential that became disabled, refreshing or cooling during the wait is not retried, nothing is retried once the client got its first bytes, and a request without such a binding (sessionless, a session's first request, a non-fork subagent joining its parent) moves on at once. Each retry logs `session-affinity: transient failure on the bound auth, retrying it | ... retry=1/2 wait=500ms`.
- **A transient failure keeps the credential's other sessions.** Upstream cools a credential's model for a minute after a 500, 502, 503, 504 or 529, and the conductor leaves a cooling credential out before the selector sees it: every session bound there moved on its next request, and wrote its whole context into another account's cache, because of one request's failure. A provider with one credential answered every request with a 503 for that minute: after each of ten OpenAI overloads one evening, Codex's next request got the router's 503 within 40 ms and its session waited a minute. With expiring-first placement under session affinity, the first minute of a credential's streak of transient failures on a model is soft: no cooldown and no binding dropped, so the sessions bound there keep the credential and a client's retry reaches it; new sessions and failovers are placed on other credentials until the cooldown upstream would have applied ends or the credential answers, unless every candidate failed too; and a failover attempt that failed puts its session back on the credential its request was bound to, so a request that tried every account during an overload leaves its session where its cache is. The streak runs from the first failure since the credential last answered on that model, and a quiet minute starts a new one. A streak longer than a minute is the credential's own trouble: its failures cool it and move its sessions, as upstream does. A request still fails over to another credential within itself, as before: Claude Code gives up an Opus request after three 529s in a row through a gateway, so handing a client its 529 instead would end its turn. Other placements than expiring-first keep upstream's cooldown, since nothing would place new sessions away from the failing credential. Each soft failure logs `session-affinity: transient failure kept the auth and its sessions | ... status=529`.
- **Bindings survive routing reloads.** A config reload that changes a routing setting (the strategy, session affinity, its TTL or subagents setting, an expiring-first setting) rebuilds the selector, and the old selector's binding cache went with it, so every session was placed anew on its next request. The Anvil app rewrites `config.yaml` at launch when it changed, and the panel writes it too. The new selector now takes the old one's bindings, and the bindings a credential failure suspended, with their absolute expiries: a new TTL applies from each binding's next use.
- **Bindings survive restarts.** The router restarts with the app that runs it (7 times in the two days of the sample), and the bindings lived in memory only, so each restart placed every session anew. With `routing.session-affinity-persist` (on by default; it needs session affinity) they are kept in `session-affinity.json`, in `WRITABLE_PATH` when it is set (the Anvil app sets it to the router's data folder), else next to `config.yaml`. The file is versioned JSON listing each binding's key, its other alias keys, its credential and its absolute expiry. It is written atomically (a temporary file in the same folder, readable by this user only, renamed over it), at most every 30 seconds while bindings change, and once more on a graceful stop: a signal, or the lifeline's `shutdown` line or EOF, which all end in the service's stop. A change arms one save timer; nothing runs while nothing changed. At start, expired and malformed entries are dropped, a corrupt or foreign file is logged and ignored, and the cache's capacity bounds what is restored. A restored binding is used like a live one: its credential is checked at every pick, so a binding to a removed credential fails its session over.
- **A conversation's date survives restarts.** A cloaked request carries the day of its conversation's first request in a currentDate reminder at the start of the conversation, a pin that keeps the cached prefix across midnight. The pins lived in memory only, so a restart on a later day pinned the new date, and the conversation's next request rewrote its first message and with it its whole cached context: one night the app restarted at 00:20, and every session that had begun the evening before paid for it. With `routing.session-affinity-persist`, each conversation's continuity (its pin, its previous message and request, its prompt id) is kept in `claude-continuity.json` beside the bindings, written and restored as they are: atomically, at most every 30 seconds while it changes and on a graceful stop; at start, expired, malformed and repeated entries are dropped, a conversation already live keeps its own, and the 4,096 most recently used are restored. An entry lives an hour after its conversation's last request, as long as the cache it protects.
- **A client's tool names survive its key.** A cloaked request names each of the client's tools as a tool of a virtual MCP server (`mcp__<two words>__<word>_<Name>`), from an HMAC keyed by the client's API key. A client whose key changes gets new names for every tool, and the tools lead the prompt, so each conversation that goes on writes its whole context to the cache again. The Anvil app makes new client keys at every start of its server, so every app restart rewrote every open session: 60 sessions and $203 at API prices over five restarts in one evening. `upstream.claude.mcp-alias-secret` (`claude-code.mcp-alias-secret` in the legacy layout) keys the names in place of the client's key, for every client; Anvil sets it to a secret it makes once per installation. It stays out of the management API's JSON view of the config, and a reload that changes it logs `claude-code.mcp-alias-secret: updated` without its value. Unset, each key names its own tools, as upstream.
- **Logs.** Every pick logs `expiring-first: pick | ...` (at info with `log-picks`, otherwise debug) with its pool as `reason`: `focus`, `most-urgent`, `no-data`, `low-headroom` (naming the windows) or `all-gated`, and for a failover `failover-stay-power` (with `stay_power=` and `bindings=`), `failover-low-headroom` or `failover-all-gated` (a usable focus still answers `focus`). The info-level `session-affinity:` line of a failover names the credential left (`from=`) and that reason; after a credential failure it reads `bound auth failed, reselected`. A pick that left out credentials which failed transiently a moment ago logs `expiring-first: left out auths that failed transiently a moment ago | ...` at the same level as its pick.
- **Priority tiers** keep their meaning: only the highest available tier is considered.

`GET /v8/management/routing/quota-readings` (management key required; not on `/v0`) shows what the selector sees: per credential, its effective windows with `remaining_percent`, `resets_at`, `observed_at` and `source` (`header`, `usage` or `poll`), whether it is `usable` and why not (`gate_reason`, such as `"5h exhausted"` or `"7d exhausted"`) and until when (`gate_resets_at`, the latest reset among the gating windows: a gate holds on the readings the router keeps however old they are, and a supervising app says the hold and its end from it; round 17 of Anvil's convenience audit, B7's review), whether it has `headroom` and, without it, why (`headroom_reason`, such as `"5h at 14% left"`), its `urgency_per_hour`, its `rank` within its provider in the placement order above (1 is where a new session goes next; 0 means gated, unavailable or in a lower tier), and whether it is `focused`, with `focus_until` (the focus's end, `null` without one or when it is not focused). A credential that failed transiently a moment ago, on any model, carries `avoided_until` and ranks after the others until then, as new sessions go elsewhere; otherwise a focused credential that is ranked at all is rank 1. The endpoint and the selector share one ordering function, so the ranks cannot drift from the picks. Model-scoped windows are ignored there, so the view matches a request for an unscoped model.

### Focus

Focusing a credential makes the router use it for every request it can serve, until the focus ends or is removed. It is meant for an account whose weekly quota should be burned first, such as one that just got a full weekly reset: the 7-day window resets whether its quota was used or not.

- **One per provider.** Focusing a credential replaces any focus of its provider. Focuses of different providers apply side by side.
- **What it can serve.** The focused credential must be among the selector's candidates: not disabled, cooling down or otherwise unavailable, and in the highest available priority tier, so priority tiers keep their meaning and a focus below the top tier does nothing. And its readings must not gate it for the request's model: neither its 5-hour nor its 7-day window may be exhausted, nor a window scoped to the requested model family (an exhausted Fable window gates Fable requests only). Then the pick is the focus, whatever the urgencies, logged with the reason `focus`. Otherwise the pick is the normal expiring-first pick.
- **Threads move to it.** Focus deliberately overrides session affinity: a thread bound to another credential moves to the focus on its next request that the focus can serve, whether the binding came from an explicit session ID, the fallback key or the prompt-prefix (LCP) match, and is rebound to it. The log shows `session-affinity: focus takes over the binding | session=... from=<auth> focus=<auth>`. The moved thread rebuilds its prompt cache on the new account once.
- **Afterwards.** A thread moved to the focus stays bound to it, like any binding. When the focus ends, is removed or becomes gated, its threads stay on that credential until it becomes unavailable (for example a 429 cooldown) or the binding expires; new threads go back to the expiring-first order.
- **Only with `expiring-first`.** The other strategies ignore the focus.
- **Ends.** A focus with an end is inert from that instant on, everywhere, and is dropped at the next change or start. A credential that is removed loses its focus within a minute (the quota observer's tick).

The endpoints need the management key (or passwordless trust) and exist only on `/v8`. Every answer, `200`, is the list of active focuses whose credential still exists, by provider:

```json
{"focus":[{"auth_id":"claude-a.json","auth_index":"1a2b3c4d","name":"claude-a.json","provider":"claude","until":"2026-10-21T12:00:00Z","set_at":"2026-10-19T12:00:00Z"}]}
```

`name` is the credential's file name as the credential list shows it, or its ID when it has none; `until` is `null` for a focus without an end.

| Request | Effect |
|---|---|
| `GET /v8/management/routing/focus` | The list. |
| `PUT /v8/management/routing/focus` with `{"name":"<auth ID or file name>","until":"<RFC 3339>"}` | Focuses the credential, found by ID, then by file name; `"until": null` or no `until` means no end. 404 `{"error":"auth file not found"}` for an unknown credential, 409 for a plugin's virtual credential, 400 for a body that is not such an object, an `until` that is not RFC 3339 with a zone, or one that is not in the future. |
| `DELETE /v8/management/routing/focus?name=<auth ID or file name>` or `?provider=<provider>` | Removes that credential's focus, or the provider's. Exactly one of the two (400 otherwise); removing a focus that is not there succeeds. |

**Persistence.** The focus is kept in `routing-focus.devyre` in the auth directory (`auths\` here, so `backup.ps1` includes it): `{"version":1,"focus":[{"auth_id":...,"provider":...,"until":...|null,"set_at":...}]}`, mode 0600, replaced atomically through a temporary file. It is not a `.json` file because the auth watcher loads every `*.json` there as a credential. The server reads it once at start; a missing file means nothing is focused, and an unreadable or invalid one is logged as a warning and ignored, so nothing is focused and the next change replaces it. A change that cannot be saved answers 500 and changes nothing. Only a configured auth directory is used: the server binary always resolves `auth-dir` (its default included) before it starts, so a config built in code without one (tests, embedders) keeps the focus in memory only and never reads or rewrites the default directory, which may hold another deployment's focus. So does an auth directory that does not resolve.

**Readings.** Response headers and usage bodies feed one in-memory store, and the newest observation of each window wins. A usage body lists every window the provider reports, so a window it no longer reports is dropped. The store is cleared on restart and refills as described above.

**Usage cache.** `api-call` GETs of `https://api.anthropic.com/api/oauth/usage`, `https://api.anthropic.com/api/oauth/profile` and `https://chatgpt.com/backend-api/wham/usage` are cached per credential: Claude usage for 5 minutes, Codex usage for 60 seconds, the Claude profile for an hour. Concurrent requests share one upstream call, an upstream failure is answered with the last good body, and a Claude 429 backs that credential off for 5 minutes, doubling up to an hour. Every response the cache handles carries an `X-CPA-Usage-Cache` entry in the returned `header` map:

| Value | Meaning |
|---|---|
| `hit` | A fresh cached body; upstream was not called. |
| `miss` | Upstream was called because nothing fresh was cached. |
| `bypass` | Upstream was called because the request asked for a refresh. |
| `stale` | An expired cached body, served because upstream failed or the credential is backed off. |
| `backoff` | The stored Claude 429, served during a backoff when no body is cached. |

- Send the request header `X-CPA-Usage-Cache: refresh` to skip a fresh cached body. It is honored once the last upstream call for that URL is at least 30 seconds old; inside that floor the cache answers.
- The Claude usage URL with a query string, such as the panel's reset-grant check `?cedar_ember=1&skip_spend=1`, is cached under its full URL for 5 minutes, for up to 4 distinct query strings per credential. Further query strings are not cached: each request for one goes upstream (`miss`). Either way the call counts toward the poller's 10-minute Claude gap and shares the credential's 429 backoff, because Anthropic limits the endpoint per account whatever the query.
- A successful `POST`, `PUT`, `PATCH` or `DELETE` through `api-call` for a credential, such as a redeemed reset, makes that credential's cached responses stale, so the next read shows the new state. A Claude backoff still holds.

### A model's own allowance holds that model alone

Anthropic names the limit that refused a request in its representative claim. Three claims are a
model's own weekly allowance: `seven_day_overage_included` (Fable's, its window `7d_oi`,
`7d:fable`), `seven_day_opus` and `seven_day_sonnet`. Claude Code calls them the Fable, Opus and
Sonnet limits, and when one is used up it offers to switch off the model: the account's other
models still serve. Upstream reads a Fable or overage rejection as the model's own only when the
429 also confirms both shared windows below their limit (a status of allowed, or a utilization
below 1), and any other claim as the whole credential's. A 429 that left out the shared windows'
status and utilization, as Anthropic does for a window it says nothing of, therefore held the
whole credential, every model, until the allowance reset: on 2026-11-16 six of an owner's seven
accounts stopped serving Opus and Sonnet for days on their Fable allowance alone, while their
shared windows had room (`quota: held ... scope=credential rejected=7d:fable,overage
claim=seven_day_overage_included`).

Now a 429 whose claim names a model's own allowance, with neither shared window reported at its
limit, holds that model alone (`devyreModelAllowanceRejection`): it backs off on its own, and the
reading of its window gates the model on that credential until the window resets, as upstream
treats a confirmed Fable-only rejection. A shared window reported rejected, at a utilization of
1 or more, unreadable or in a status this code does not know keeps the whole credential held.

### A limit beside signed-out accounts is still the limit

A request no credential can take is refused with the model cooldown (429, `model_cooldown`, its
`reset_seconds` the first hold's end) when each credential that takes it again in time is held
for a limit, whatever keeps the others out until someone acts: signed out (a 401 or an invalid
grant, which the router tries again every 30 minutes, each try meeting the same refusal until a
sign-in changes its tokens), an access token expired with nothing to renew it, or turned off
(`devyreLimitSummary`, `devyre_limit_refusal.go`). A request whose last try met such a refused
sign-in while the rest are so held, as the first request after a signed-out account's 30 minutes
does, ends as the limit too, not with that 401 (`devyreLimitOverSignIn`); one whose last try met
the limit itself ends with the provider's refusal, which carries its reset. Upstream refuses with the cooldown only when every candidate cools
down, and otherwise with 503 "no auth available". So on 2026-11-24, with four of seven Claude
accounts signed out on one computer and the other three at Fable's weekly limit, every Fable
request was refused as a server outage: Claude Code retried each 503 ten times and ended the turn
with "Claude's API returned a server error", and Anvil, which has a session wait for usage only
after a limit, left the session failed when the limit lifted. A credential that comes back by
itself (another failure's retry time) is no limit: beside one, the refusal stays the 503, and
every credential signed out stays the terminal refusal it was. The conductor's selection, the
scheduler and the mixed-provider scheduler decide it alike. Before the router held a signed-out
credential's 30-minute retry as a reason to answer 503, and ended such a request with the 401,
which Claude Code reports as a sign-in to fix (checked against Anvil's live test of the router
build, `apps/server/src/router/limitBesideSignedOut.test.ts`).

### A websocket the upstream failed ends with a close frame

On 2026-12-03 OpenAI refused a Codex turn over the websocket with a 429 "Codex is at capacity,
please try again later" (type `rate_limit_error`, code `turn_rate_limit_exceeded`), for one model.
Upstream keeps credential, quota and transport failures from the client so it reconnects and
another credential may serve; it did so by closing the client's TCP connection with no close
frame, which Codex reported as "Connection reset without closing handshake", retried five times
over about 47 s and fell back to HTTPS, where the router's own retries met the same 429. Now such
a failure ends the socket with a close frame (`closeForSilentUpstreamError`: 1013 for a 429 or a
503, else 1011, its reason the upstream's status and error code or type alone, never a message, an
address or a credential), and a 429 that says "at capacity" and is no account's
`usage_limit_reached` is shown to the client as the upstream said it
(`isUpstreamCapacityError`): no other credential and no reconnect serves it for now. Anvil reads it
as the provider's outage, which passes (providers/codex/failures.ts).

### A long limit ends a Codex turn at once

On 2026-12-23 and 24 every ChatGPT account on one computer was at its limit until December 26, and
Codex 0.180.0 sessions showed "retrying" for up to ten hours without a word more. The router's
refusal while it holds every credential, the model cooldown, was a 429 that Codex reads as
retryable: it ends a turn as a usage limit only on `error.type` `usage_limit_reached`
(`codex-api/src/api_bridge.rs`), and waits out any other 429's `Retry-After`, however long
(`core/src/responses_retry.rs`), which here ran to the reset, two and a half days on. The websocket
closed on the same refusal first, so Codex reconnected five times before it asked over HTTP. A
session whose request still reached OpenAI got OpenAI's own `usage_limit_reached`, and ended as it
should.

Now a model cooldown whose hold lasts longer than two minutes (`longestWaitedHold`) is told to a
Responses client as that error (`asUsageLimitRefusal`, `devyre_usage_limit.go`): the same 429 with
`error.type` `usage_limit_reached` and `error.resets_at`, the first hold's end in Unix seconds,
beside the `code`, message, `reset_seconds` and `Retry-After` it had. It goes out over HTTP,
compaction's requests included, and as an `error` event on the websocket, where no reconnect would
change it. What stays as it was:

- A hold of two minutes or less: Codex waits it out and goes on with the turn by itself.
- A websocket request pinned to one credential: the refusal is that credential's alone, and another
  may serve the client, so the socket closes and the client reconnects, pinned to none.
- A credential's own `usage_limit_reached` from OpenAI on the websocket, beside another that serves:
  closed unsaid, for the same reason (the next section).
- Claude's form of the refusal, `rate_limit_error`, which Claude Code reads. The type is added in the
  Responses handlers, never in the model cooldown's own text (`modelCooldownError.Error`), whose
  `error.type` Claude's form would take over.

`TestDevyreUsageLimit*` in `sdk/api/handlers/openai` and `TestDevyreALongLimitStaysClaudesRateLimit`
in `sdk/api/handlers/claude` cover it.

### A used-up account is said at once when no other serves

On 2026-12-24, on a computer with one ChatGPT account, used up until December 26, a new Codex session
said "Reconnecting..." four times over about ten seconds before it said the limit. Seven times OpenAI
answered the router's websocket with a 429 `usage_limit_reached`, and seven times the router closed
the client's socket unsaid, so that a reconnect could land on another account. There was none.

It asked OpenAI each time because the account was not held. The Codex executor signals that its
upstream socket ended before it hands on the answer that ended it; the handler closed the client's
socket on that signal, which cancelled the request, and the conductor drops the result of a cancelled
request. The hold was a race: a test of it found the account held after 4 of 40 such refusals. Beside
a second account the reconnect went back to the used-up one, for the same reason.

Now, on the Responses websocket:

- While a response runs, the signal leaves a usage limit to its stream, which brings the answer through the conductor. The
  account is held until its `resets_at` before the client's socket ends, and the next request does not
  ask OpenAI again.
- When no other credential can take a request for the model (`DevyreAnotherServes`, by the state
  selection reads: turned off, held, signed out and reconnecting ones cannot), the client gets the
  `error` event in OpenAI's own words, in the middle of a session too. Codex ends the turn on it at
  once.
- When another can, the socket closes as it did, and the reconnect lands on that one. The request is
  not moved to it in place (`devyreSocketMetLimit`). In the middle of a session the close is the 1012
  that asks for a full replay, which the race with the signal used to hide behind the 1013.
- With steering the duplex stream already moved the request in place, and still does. Under Home,
  which picks the credentials itself, whether another serves is not known, and the socket closes.

`TestDevyreTheLastAccountsLimit*` and `TestDevyreALimit*` in `sdk/api/handlers/openai`, and
`TestDevyreAnotherServes` in `sdk/cliproxy/auth`, cover it.

### Every account reconnecting is a passing refusal

A request every candidate of which is reconnecting (its access token ran out and the router renews
it by itself: a passing refresh failure's next try, or a refresh that is due), each other one held
for a limit or out until someone acts, is refused with its own code (2026-11-28,
`accountsReconnectingError`): 503 `accounts_reconnecting`, `retry_seconds` in its body and
Retry-After at the first try, or the first hold's end where that comes sooner, through the
conductor's selection and both schedulers alike, and in place of a refused sign-in that met the
last try (`devyreLimitOverSignIn`). Upstream answered 503 "no auth available", which Claude Code
read as a server error: the turn ended "Claude's API returned a server error" and Anvil had nothing
to take the session up by. Anvil reads the code as passing ("This computer’s Claude accounts are
reconnecting") and takes the session up as an account serves again. Beside one that comes back by
itself for another reason, the refusal stays upstream's 503. Where every reconnecting candidate is
one the provider's API refuses (`devyreAPIRefusalHold`), the refusal names that cause instead of a
token run out: "the provider refuses its requests, accounts_refused" in its message, `reason`
`accounts_refused` in its body (the attack on round 4's next fixes: a long refusal's turn ended on
words that said every access token ran out).

### A gated window holds until it clears

`quotareading.Store.Held` (`devyre_gate_hold.go`; round 11 of Anvil's convenience audit, F4). Two
sources read one window: a reply's headers give its use as a fraction (`utilization` 0.981), the
usage body as a percent (97 or 98), and the newest observation of each window wins. At the gate's
edge the two disagree by a point either way, so with no more than that the gate followed whichever
source read last: on 2026-12-05 one Claude account went "At limit" and back 22 times between 03:13
and 05:30 UTC, every ten minutes for 20 to 40 seconds (`TestQuotaReadingGateFlipsBetweenSourcesUnlessHeld`
reproduces it). Now a window at or under the gate with a reset ahead is held, per credential and
window, with the reset of the period it gated in and the observation that gated it; a reading of it
that does not clear the gate by `GateHoldMargin` (3 points) gates as one exhausted (`Window.Held`,
`Evaluate`), its gate's reset that period's. It lets go at a newer reading of that window that
leaves more than the gate and the margin (a plan restored, a reset granted read back), at the reset
of its period, at a cooldown reset (`Store.Reset`) and when the credential is forgotten. Within a
period a window's use only grows, so a reading a point under the gate after one at it is the
coarser source, never usage given back. The selector and `quota-readings` read the same holds
(`viewExpiringFirst`), so the listing's `gate_reason` holds as routing does.

### A cooldown reset forgets the readings before it

`POST /v8/management/routing/cooldown/reset` (and `/v0/management/reset-quota`) with
`{"auth_index": "..."}` says a credential's quota started over: a client redeemed a reset its
provider granted, or an operator cleared a cooldown they know to be wrong. Upstream clears
the conductor's cooldown, so requests may go to the credential again. The fork also drops
what it read of the credential's quota before (`devyre_quota_reset.go`,
`quotareading.Store.Reset`):

- every stored window observed at or before the reset, and any such window recorded later (a
  usage read that was on its way);
- the header signals of the credential's last response, which for a rejected credential read
  `rejected` until its next response: `quotareading.Effective` ignores signals observed at or
  before the reset;
- its cached usage, as a write through `api-call` does, so the next usage read goes upstream.

Without this the selector kept gating the credential on a window that read exhausted, and
`quota-readings` kept listing it at its limit, until it served a request or its usage was
read again, which Claude may refuse for minutes after a reset (the usage endpoint is rate
limited per account). The credential has no reading until the next observation, and one
without readings has headroom. The reset restores no quota at the provider: a credential
that is still limited there answers 429 to its next request and cools down again.

A cooldown lasts until its deadline, in memory unless `save-cooldown-status` keeps it across
restarts, and nothing asks the provider meanwhile. So a client that redeems a reset calls this
endpoint; usage recovery (below, for Claude and for ChatGPT) covers a reset redeemed elsewhere
and a restored plan, once a fresh usage response arrives.

The body may also name when the quota started over, `observed_before` (RFC 3339; never read
as later than now). A reset used on one computer reaches the routers of the account's other
computers as soon as they can be told, which for one that was away is once it is back: its
credential may have run out again meanwhile, and that rejection is newer news than the reset.
So when the provider refused one of the credential's requests on its quota after that time
(`DevyreRejectedSince`), the reset changes nothing, answers `"status": "kept"` and logs
`hold kept` with `it was refused for its quota after its limits started over`; otherwise it
lifts the holds and drops the readings observed up to that time, and later ones stand. A
router without this field resets as before, which costs at most one rejected request.

### The log says what holds a credential back

Upstream logs a rejection as `upstream execution failed ... err=<body>` and, for Claude,
`parsed Anthropic rate limit reset headers`, whose rejected windows and deadline are logrus
fields: the log formatter prints the message and a fixed list of field names, and those are not
among them. Neither line says what the router did with the rejection, and nothing said that a
hold ended early, or why a usage reading left it standing. A report of sessions that fail for
usage could not be read from `main.log`. Three lines, with their values in the message as the
selector's lines have them (`devyre_quota_log.go`):

```
quota: held | provider=claude auth=<identity> model=claude-opus-5-5 scope=credential rejected=7d claim=seven_day until=2026-11-14T10:00:00Z in=71h59m0s
quota: back in use | provider=claude auth=<identity> by=usage
quota: hold kept | provider=codex auth=<identity> why="its usage does not show room at every limit"
```

- **held**: a 429 put the credential (`scope=credential`) or the requested model
  (`scope=model`) in a quota cooldown, until `until`. `rejected` names the limit windows the
  provider rejected it on, as the quota readings name them: Claude's by the status headers that
  say `rejected` (`5h`, `7d`, `7d:fable`, `overage`; `unified` when only the overall status
  does), with the representative claim it names; ChatGPT's by the windows its headers report
  full (`primary`, `secondary`), else `usage_limit` for its usage-limit error; `none` for a
  rejection that names no window, an ordinary rate limit. Nothing is said of a 429 that held
  nothing back.
- **back in use**: the credential takes requests again before its hold's deadline, `by=usage`
  (a fresh usage response
  contradicted the rejection, recovery below) or `by=reset` (a cooldown reset a client asked
  for, above).
- **hold kept**: a fresh usage response reached a credential a limit holds back and lifted
  nothing: `its usage does not show room at every limit`, `its usage contradicts no rejection
  on record` (the hold is not one the usage speaks of: an ordinary rate limit, a rejection
  whose own evidence a later result replaced), or `it changed while its usage was read`.

What a provider sends reaches a line only as one of those fixed names, or, for Claude's claim,
when it is a plain name: it cannot break a line or forge a field.

`back in use` is said only once no credential-wide block holds the credential. When a usage
reading ends some models' own holds while a block it does not contradict still stands, the
log says `quota: models back in use | ... models=<models> by=usage` and why the credential is
still held. Before 2026-11-16 that read `back in use`, and the credential took no request.

### Claude subscription recovery

A fresh, complete Claude usage response can lift a subscription-window cooldown before
its old reset time, for example after a plan is restored. Previously the usage cache updated
the meters while the conductor kept rejecting requests until that old deadline.
`ReconcileClaudeUsage` (`sdk/cliproxy/auth/devyre_usage_recovery.go`) reconciles both model
and credential availability, the scheduler, the registry and persisted cooldowns. Both shared
windows must have room, and every rejected window must now be reported as available. The
credential's generation and registration must still match the snapshot taken before the
usage call; a rejection or replacement during that call wins even on the same clock tick.

A shared window the response reports as a limit the account does not have counts as room: a
plan without a 5-hour limit answers `five_hour: null` (`quotareading.ClaudeUsageUnlimited`),
and its usage lists the weekly window alone. A window the response leaves out says nothing,
and at least one shared window must be listed. Before, both had to be listed, so such an
account stayed blocked until its old reset time whatever its usage said.

The evidence of a credential-wide block is any model whose own last result was rejected on a
shared window, while that rejection's cooldown still runs. When an account runs out, the
requests in flight on it are rejected, often for more than one model: each rejection writes
the credential-wide block over the other models' states (`credential_quota`) and keeps the
later of the deadlines, each of which has its own fuzz. So the model whose state still reads
`quota` need not hold the block's deadline, and the models rejected before it read
`credential_quota` with an error of their own. Recovery used to ask for one model with both,
found none in half the orders, and otherwise left the models rejected first blocked. Now each
model that carries its own subscription rejection is evidence of the block, and is lifted when
the usage contradicts the windows it was rejected on.

Only actual fresh usage responses qualify, from management refresh or the idle poller.
Cache hits, stale fallbacks, profile reads and partial query variants cannot lift a limit.
Ordinary rate limits, billing, authentication and unrelated model errors are preserved.
A model's new 429 drops its previous response's passive signals before observing its own:
older subscription headers must not make a later per-minute limit look recoverable.
The credential's passive signals continue to feed the usage meters.

A rejection that named none of the shared windows but named a model's own allowance or
overage, which the router held credential-wide only because the 429 left the shared windows'
room unconfirmed (above, "A model's own allowance holds that model alone"), is evidence of a
block that depends on both shared windows: a fresh reading with room in both lifts it, and the
model's own hold stays while its window is spent (`claudeCredentialWindows`). Before
2026-11-16 such a block was no evidence of anything: a reading after a usage reset lifted
Fable's own hold, kept the block that stopped every other model until its old deadline, and
logged the account back in use. A rejection no window explains (only the overall status says
`rejected`) is still none.

### ChatGPT usage recovery

ChatGPT refuses a request of an account at a limit with the error type `usage_limit_reached`,
and upstream then blocks the whole credential until the reset that refusal named (the requested
model alone under `upstream.codex.model-level-cooling`). Nothing lifted that block before its
deadline: a reset credit redeemed in the ChatGPT app or in Codex, which starts the limits over
at once, left the credential out of use until the old time, or the next start. The usage cache
showed the new usage meanwhile.

A fresh, complete `/wham/usage` response now lifts it (`ReconcileCodexUsage`), from a management
refresh or the idle poller, which reads an idle ChatGPT credential every 5 minutes, when the
response shows the account at none of its limits (`quotareading.CodexUsageHasRoom`):

- `rate_limit` lists at least one window, is not `limit_reached` and not disallowed, and every
  window it lists is below 100 percent used;
- every entry of `additional_rate_limits`, a model's own limit such as GPT-5.3-Codex-Spark's,
  says the same of its own `rate_limit`. Which limit refused a request is not known afterwards
  (the refusal names none), so one of them still reached leaves the block: lifting it on the
  main windows alone would let the next request for that model block the credential again.

A window without a usable `used_percent`, a body that is not the endpoint's shape and a
malformed one are no evidence. The code-review limit and the credits take no part.

The evidence of the block is a model whose own last result was that refusal (a 429 whose body
names `usage_limit_reached`, as `isCodexUsageLimitError` reads it), recorded before the usage
call started, while its cooldown still runs. The block, that model's cooldown and the states
the block was propagated to are lifted; when several models were refused as the account ran
out, each is. A later per-minute rate limit, a model at capacity and any other failure of a
model replace that evidence and stand: the account's usage says nothing of them. The guards
are Claude's: the credential must not have changed since the usage call started, a cached or
stale response lifts nothing, and a disabled credential or one whose sign-in failed stays as it
is. Each provider's response lifts its own credentials alone.

## How to run

This runs on this PC with Docker Desktop, and Tailscale fronts it. Prerequisites:

- Docker Desktop running, with "Start Docker Desktop when you sign in" enabled.
- Tailscale logged in, with MagicDNS and HTTPS certificates enabled for the tailnet (admin console, DNS page).

The panel is built into the image, so nothing else is needed: no token, no download, no access to the panel fork.

Steps, from the repository root in PowerShell:

1. **Secrets and config.** Run `devyre\scripts\new-secrets.ps1`. It creates `%USERPROFILE%\.cli-proxy-api\{auths,logs,static,plugins,secrets}`, restricts `secrets\` to your user, generates the management key and one key per client (`t3-code`, `claude-code-cli`, `codex-cli`, `other-devices`), and renders `config.yaml`. It prints the management key once: save it in your password manager. Client keys stay in `secrets\client-*.txt` and are never printed.
2. **Compose variables.** Copy `devyre\deploy\.env.example` to `devyre\deploy\.env`, then set `CPA_HOME`, `CPA_TZ` and, after step 4, `CPA_PUBLIC_URL`.
3. **Build and start.** Run `devyre\scripts\up.ps1`. It builds `cpa-devyre:current` and tags the same image `cpa-devyre:<git sha>` for rollback (`<git sha>-dirty` when tracked files have local changes). Then it recreates the container with `docker compose up -d --force-recreate` and waits for `http://127.0.0.1:8317/healthz` and `/management.html`.
4. **Publish on the tailnet.** Run `devyre\scripts\tailscale-serve.ps1`.
   - When Tailscale Serve HTTPS is enabled for the tailnet, it serves `https://<machine>.<tailnet>.ts.net:8318`.
   - Otherwise it prints the one-time enable link and falls back to `http://<machine>.<tailnet>.ts.net:8318`. That URL is tailnet-only and WireGuard-encrypted between devices, so the panel opens from your phone either way.
   - The serve config persists across reboots.

   Other devices use that URL; on the CPA host, `http://127.0.0.1:8317` keeps working. To point this PC's PowerShell profile at the tailnet URL instead, run `devyre\scripts\new-secrets.ps1 -PublicUrl <url>`. It writes `%USERPROFILE%\.cli-proxy-api-client\public-url.txt`, outside the folder the container mounts, so nothing in the container can change where your clients send requests.
5. **Passwordless access and the exposure check.** Run `devyre\scripts\tailnet-trust.ps1 -Include <this PC>,<phone>,<laptop> -ShowOnly` with the exact MagicDNS names, check the device table, then run it again without `-ShowOnly` and confirm the new devices. Then run `devyre\scripts\exposure-check.ps1`; it must end with 0 FAIL. Skip the first command to keep every request keyed. See [Tailnet-only and passwordless](#tailnet-only-and-passwordless).
6. **Log in accounts.** Open the panel (`http://127.0.0.1:8317/management.html` on the host, or `<tailnet URL>/management.html` from another device). On an allowed device it opens straight into the dashboard; elsewhere, log in with the management key. Under OAuth Login, add each Claude account, using a separate browser profile or private window per account.
7. **Wire the clients.**
   - T3 Code: follow `devyre\clients\t3-code.md`.
   - Claude Code CLI, either way:
     - **`claude-pool`.** Copy `devyre\clients\claude-pool.cmd` to a folder on PATH, for example `%USERPROFILE%\.local\bin`, next to `claude.exe`. Then `claude-pool` runs Claude Code through the pool and plain `claude` stays on your own login. It works in cmd, PowerShell and Git Bash with no execution-policy change.
     - **Profile functions.** Dot-source `devyre\clients\powershell-profile.ps1` from `$PROFILE`. In a new shell, once the accounts are logged in, run `Enable-CpaPool`, which makes plain `claude` pooled. Windows PowerShell only loads `$PROFILE` when the execution policy allows scripts; the default Restricted policy skips it.
   - Codex CLI (optional): see `devyre\clients\codex-config.toml`.

Day to day:

- After pulling changes, run `up.ps1`. To restart without building, run `up.ps1 -NoBuild`; it always recreates the container.
- **Change settings through the panel or the management API.** Editing `config.yaml` on the Windows host does not reach the running server: CPA hot-reloads on file events, and Docker Desktop does not deliver them for host-side writes to the mounted folder. After a host-side edit to `config.yaml` or `auths\`, restart the container right away with `up.ps1 -NoBuild` or `docker restart cpa`. Until then the server keeps its old settings, and some management writes (deprecated `/v0` writes, plugin installs and deletes) save its in-memory config over your edit.
- Logs are in the panel's Logs Viewer, or run `docker logs -f cpa`.
- To rotate secrets, run `new-secrets.ps1 -Rotate`. It keeps the previous `config.yaml` as `config.yaml.bak-<timestamp>`, carries `management.tailnet-auth` (the passwordless devices, which exist only in `config.yaml`) over unchanged, and restarts the running container, so the old keys stop working at once. Then update the password manager, the T3 hub key and T3's `ANTHROPIC_AUTH_TOKEN`. If an allowed device may be compromised, add `-ResetTailnetAuth`: the block then comes from the template with empty lists, nothing is keyless, and you allow your devices again with `tailnet-trust.ps1 -Include <names>` (a run without `-Include` has nothing to keep).
- To bypass the pool, use `claude-direct` for one run, or `Disable-CpaPool`. In T3, use the "Claude Direct" instance.
- After a tailnet rename, run `tailscale-serve.ps1`, then `tailnet-trust.ps1` with no arguments, then `exposure-check.ps1`.

## Keep it running

- **Start now:** double-click `devyre\start-cpa.cmd`. It runs `devyre\scripts\ensure-running.ps1`, which checks the chain and fixes only what is down:
  1. If the Docker engine is unreachable, it starts Docker Desktop and waits up to 5 minutes for the engine.
  2. If `cpa` is not answering `http://127.0.0.1:8317/healthz`, it runs `docker compose up -d` and waits for health. If the container is "Up" but still unreachable (no port published), it recreates it.
  3. If the tailnet URL is down, for example after a tailnet rename, it runs `tailscale-serve.ps1 -Http`, at most once an hour.
  It is safe to run any time.
- **Autostart:** run `powershell -ExecutionPolicy Bypass -File devyre\scripts\install-autostart.ps1` once.
  - It registers the per-user scheduled task "Devyre CPA", which runs `ensure-running.ps1` hidden at every sign-in (after 30 s) and every 5 minutes after that.
  - A crash, a Docker restart, sleep/resume or a tailnet rename heals within minutes.
  - It starts Docker Desktop itself, so it works even when Docker Desktop's "start at sign-in" entry is disabled in Task Manager's Startup apps.
  - No admin rights are needed. Docker Desktop runs only inside a signed-in session, so CPA comes up when you sign in, not at the login screen.
  - Remove it with `install-autostart.ps1 -Remove`.
- **Log:** `%USERPROFILE%\.cli-proxy-api\logs\ensure-running.log`. A healthy check writes nothing.
- **OAuth callback ports are optional.** 54545 (Claude) and 1455 (Codex) live in `devyre/deploy/docker-compose.oauth.yml`. At boot Windows reserves random blocks of the dynamic port range (49152-65535) for Hyper-V (`netsh interface ipv4 show excludedportrange protocol=tcp`). When a block covers 54545, Docker cannot publish it. That used to keep the whole container down, 8317 included. Now `up.ps1` and `ensure-running.ps1` start without the overlay and log a WARN. Logins still work: paste the callback URL into the panel's "Submit Callback URL". To get the ports back after a reboot that frees them, run `up.ps1 -NoBuild`.

## Tailnet-only and passwordless

CPA is reachable only from this PC and from your tailnet, never from the LAN or the internet:

- The container publishes 8317, and 54545 and 1455 when the OAuth overlay is in effect, on 127.0.0.1 only. `up.ps1` refuses to start a compose file that publishes a port anywhere else, and stops a running container that does.
- `tailscale serve` publishes `http(s)://<machine>.<tailnet>.ts.net:8318` to the tailnet only. Funnel stays off.

On top of that, `management.tailnet-auth` lets chosen tailnet devices, this PC included through its tailnet URL, use CPA without a key. The panel opens straight into the dashboard, the management API needs no key, and with `proxy-api: true` the proxy API needs no API key either. Everything else still needs the key, exactly as before. Read [Who is trusted, and why](#who-is-trusted-and-why) first: it trusts every local process that learns the right headers.

### Set it up

1. Preview: `devyre\scripts\tailnet-trust.ps1 -Include <this PC>,<phone>,<laptop> -ShowOnly`. Names are MagicDNS names: the machine names in the admin console and in `tailscale status`, which the tailnet keeps unique, matched case-insensitively. Host names are never matched, because each node reports its own and several nodes can share one (iPhones all report `localhost`). A device that is not allowed yet must be named exactly. A wildcard such as `iphone*` or `*` only keeps devices that are already allowed, plus this PC, so on a first run `-Include *` selects only this PC. The table lists every device with its decision and the reason. Each new device is listed with its node ID, OS and registration date: a phone you just set up shows a recent date and the OS you expect.
2. Write: the same command without `-ShowOnly`. When it adds new devices, the script asks first; `-Force` skips the question once you have checked the preview, and a session that cannot ask writes nothing. The script writes only `management.tailnet-auth`, with `PUT /v8/management/config/management/tailnet-auth`, then re-reads the management section and fails unless nothing else changed. The running server applies it at once. A server built before this feature has no `/v8/management/auth/session` and would refuse the block, so the script writes nothing there and asks you to run `up.ps1` first.
3. Check: `devyre\scripts\exposure-check.ps1`. It must end with 0 FAIL.

The block: `allowed-logins` holds the login that owns this PC; `allowed-devices` holds every Tailscale IP, IPv4 and IPv6, of the selected devices; `allowed-hosts` holds this PC's MagicDNS FQDN and short name, each with tailscale serve's port (`<machine>.<tailnet>.ts.net:8318` and `<machine>:8318`), plus `localhost` and `127.0.0.1`. The server trusts a tailnet name only together with that port. An `allowed-hosts` written before this rule had bare names, which grant no tailnet trust any more: after updating the server, run `tailnet-trust.ps1` with no arguments once (`exposure-check.ps1` reports the bare names). When the block is new, `enabled` and `proxy-api` start as `true` and `allow-local` as `false`, like the deploy template: in the container every request arrives through the Docker gateway, which hides which program or container sent it, so `allow-local` would trust nothing, and this PC uses the tailnet URL (it is in `allowed-devices`) for passwordless access. Afterwards the script keeps their live values. Each list fails closed: an empty list means no keyless access through it.

- **Add a device:** re-run with `-Include` naming every device to keep and the new one by its exact MagicDNS name (the selection replaces the list), `-ShowOnly` first. Check the new device's node ID, OS and registration date, and the `allowed-devices +` lines under "Changes", before you confirm. New devices of your login need the key until you do.
- **Remove a device:** re-run without it in `-Include`, or add `-Exclude <name>`.
- **After a tailnet rename:** run `tailscale-serve.ps1`, then `tailnet-trust.ps1` with no arguments. Without `-Include` it keeps the devices that are already allowed and refreshes the names: the FQDN in `allowed-hosts` goes stale on a rename while the short name keeps working.
- **Turn it off:** `tailnet-trust.ps1 -Disable`. Every request needs a key again at once; `-Enable` turns it back on. `allow-local` and `proxy-api` are in the panel's config editor under `management.tailnet-auth`, or set one from this PC with the management key, for example: `Invoke-RestMethod -Method Put -Uri http://127.0.0.1:8317/v8/management/config/management/tailnet-auth/allow-local -Headers @{ Authorization = 'Bearer <management key>' } -ContentType application/json -Body 'false'`.

Scripts and `curl` send `X-CPA-Keyless: 1`, or any `Authorization: Bearer` value, and no key: `curl.exe -H "X-CPA-Keyless: 1" http://<machine>.<tailnet>.ts.net:8318/v8/management/auth/session` (a fork-only endpoint, not in upstream's API docs) answers `{"authenticated":true,"method":"tailnet","login":"<login>","device":"<tailnet IP>"}`: `device` is the caller's tailnet IP and `login` its login (empty for a listed tagged node). A server running natively, not in a container, with `allow-local` answers `"method":"local"` to programs of its own OS user on `http://127.0.0.1:<port>`. Trust is checked before the key, so `"key"` appears only when a valid key authenticated an untrusted request; otherwise the answer is 401. The panel probes that endpoint at start-up. The header is a constant, not a secret.

### Who is trusted, and why

A request skips the key only when all of these hold:

- `tailnet-auth.enabled` is true, and the container's direct TCP peer is loopback or inside `server.trusted-proxies` (the Docker gateway).
- It is not a Funnel request.
- Its `Host` is in `allowed-hosts`, and an `X-Forwarded-Host` equals it. An entry with a port matches only that port.
- It passes the browser guard. A present `Origin` must be this same origin, and a present `Sec-Fetch-Site` must be `same-origin` or `none`. Without `Origin`, the request must carry a non-browser signal: `X-CPA-Keyless: 1`, `Authorization: Bearer <non-empty token>`, or a non-empty `X-Management-Key`, `X-Api-Key` or `X-Goog-Api-Key`. Browsers never add these on their own; a page from another site can add one only in CORS mode, which always sends its `Origin`, and the guard rejects that `Origin`. Query keys, Basic and other schemes do not count.
- Then exactly one path applies, chosen by the `Host`:
  - **Tailnet** (this PC's MagicDNS name, through tailscale serve): the `Host` names tailscale serve's port and matches an `allowed-hosts` entry with that same port (`<machine>.<tailnet>.ts.net:8318`); a bare name, a `Host` without a port and `server.port` (8317) never count. `X-Forwarded-For` is exactly one tailnet IP that is listed in `allowed-devices`, and the `Tailscale-User-Login` that serve set is in `allowed-logins`. A listed tagged node, which serve stamps with no identity, needs only its IP, and only while `allowed-logins` is not empty. tailscale serve overwrites `X-Forwarded-For` and the `Tailscale-User-*` headers, so tailnet devices cannot forge them, and it keeps the `Host` the browser sent, which always names port 8318.
  - **Local** (a loopback `Host` such as `localhost` or `127.0.0.1`, with `allow-local: true`): a direct request from a program of the server's own OS user. The direct TCP peer must be loopback: a request through `server.trusted-proxies`, the Docker gateway included, is never local, because the proxy hides which program or container sent it (so in the Docker deployment `allow-local` trusts nothing). And the OS must say the peer's process runs as the server's user: on Windows the TCP table's owning process and its token, on Linux the socket's uid in `/proc/net/tcp`; elsewhere (macOS) nothing is local. Proxy headers (`X-Forwarded-For`, `X-Real-IP`, `Forwarded`, `X-Forwarded-Host`, `Tailscale-*`) never arrive through serve on a loopback name, so with one the request is untrusted.
- None of the headers the decision reads (`X-Forwarded-For`, `X-Forwarded-Host`, `Origin`, `Sec-Fetch-Site`, `X-CPA-Keyless`, `Tailscale-User-Login`, `Tailscale-User-Name`) appears twice.
- For the management API, trust never opens more than the key would: a management key must be configured, and `management.allow-remote` must be true unless the client is loopback. Inside the container no client is loopback, this PC and tailscale serve's hop included, so the deploy template keeps `allow-remote: true`.

Trusted management responses carry no `Access-Control-*` headers and send `Cache-Control: no-store`, so another origin can never read them. `/management.html` and the safe-mode page at `/` refuse framing (`Content-Security-Policy: frame-ancestors 'none'`, `X-Frame-Options: DENY`).

To audit keyless access, turn on `observability.logs.debug` (in the panel's config editor). Every decision is then logged at debug level, for example `tailnet-auth: management GET "/v8/management/config" trusted without a key, via=tailnet login="<login>" device=<tailnet IP> reason="allowed tailnet device"`, or `... needs the key reason="device not in allowed-devices"` for a refusal. Proxy API lines carry the request ID of their access log line. Keys are never logged.

**Keep your own automation out: tag it.** Every node on this tailnet, the CI runner and the bot VM included, is untagged and owned by the same login, so tailscale serve stamps them all with the allowed login. Only `allowed-devices` keeps them out, and an allowed CI runner or bot could read the Claude OAuth tokens through the management API. The barrier that holds is tagging those hosts in the tailnet policy (for example `tag:ci` and `tag:bot`): tagged nodes are never candidates and get no identity headers. Until they are tagged, keep in mind:

- The device list is made of Tailscale IPs, which the control plane assigns, so a device that is already allowed stays put whatever it calls itself.
- Names are a weaker signal. A node reports its own host name and OS, and its MagicDNS name follows the host name unless you pin the machine name in the admin console. A compromised automation host can therefore rename itself to look like a phone. This is why `tailnet-trust.ps1` adds a new device only when you name it exactly, never through a wildcard, and why it shows the node ID and registration date, which the node cannot change.
- The script also leaves out any device whose MagicDNS name or host name holds the token `ci`, `runner`, `bot`, `build` or `agent`, unless `-AllowAutomationName` gives its exact MagicDNS name. That guard only catches mistakes, not a machine that picked its name to slip past it.

**The trust boundary is this PC's loopback.** Inside the container, tailscale serve's hop, browsers and programs on this PC, and other containers reaching the host through `host.docker.internal` all arrive from the same Docker gateway, so the server cannot tell them apart. Software that can reach `127.0.0.1:8317` can also send forged `X-Forwarded-For` and `Tailscale-*` headers with any `Host`, the tailnet name on port 8318 included. A web page cannot: browsers never let a page set `Host`, so a page that gets the tailnet name resolved to 127.0.0.1 (DNS rebinding) reaches the loopback publish with `Host: <machine>.<tailnet>.ts.net:8317`, which the tailnet path refuses. Nothing else may listen on port 8318 on loopback; `exposure-check.ps1` fails if something does, and it sends that rebinding request itself and expects a 401. So:

- **tailnet-auth trusts every local process.** The trusted set is the allowed tailnet devices plus anything that can reach this PC's loopback and learn the headers to forge: any program of any OS user on this PC, and any container. `exposure-check.ps1` fails when a throwaway container is trusted as local.
- `allow-local` changes nothing about that: in the container it trusts no request at all, and with it off, software on this PC can still forge the tailnet headers.
- Processes running as your user can read `secrets\` and `auths\` anyway.
- Passwordless access suits only a single-user PC whose containers you trust.
- It depends on loopback-only publishing: published on the LAN, any device there could forge the headers. `up.ps1` refuses that and `exposure-check.ps1` checks it. `server.trusted-proxies` must also contain the Docker gateway. Passwordless access reads that list live, but bans and logs read it only at start, so restart the container after changing it.

### What still needs the key

- Every device not in `allowed-devices`: the CI runner, the bot VM, devices of other users, tagged nodes you did not list, and new devices.
- Funnel requests, cross-site browser requests, and requests without `Origin` that carry no keyless signal.
- RESP on port 8317 and `/keep-alive` take only the key or the local password (under `-lifeline-stdin`, `/keep-alive` also answers a supervisor's challenge with a proof, which opens nothing). `/v1/ws`, the AI Studio relay socket, is never keyless.
- Unchanged and unauthenticated, as before: the OAuth callbacks (state-matched), `/v0/resource/plugins/*`, `/healthz`, `/` and `/management.html`.

A request without a key no longer counts toward the ban, and neither do RESP's commands before `AUTH`; only a wrong non-empty key does, and five of them ban the client IP for 30 minutes. Trusted requests never touch the counter, and a wrong key on a trusted request is ignored, so T3 Code can keep any key.

**Proxy API (`proxy-api: true`).** A valid API key always wins, so configured clients keep their own usage rows and isolation. A trusted request without a valid API key is attributed to `tailnet:<login>@<device IP>` (the login is empty for a listed tagged node) or to `local`; like every keyless request it needs a non-browser signal, and any non-empty `Authorization: Bearer` or `X-Api-Key` value counts. That principal also seeds caller-scope session isolation, the Claude MCP alias secret, the Codex prompt-cache key and the xAI reasoning-replay namespace, which is why it is per device. It need not be secret: the server derives it from verified identity, and only software inside the trust boundary could forge it.

### Residual risks

- **Plain HTTP.** Over plain HTTP, only DNS authenticates the tailnet URL. On a device whose tailnet names are answered by someone else's DNS, a hostile network can serve its own page under `http://<machine>.<tailnet>.ts.net:8318`. Two cases:
  - Tailscale is off or not answering DNS on this PC, and the name is resolved to 127.0.0.1. The page then reaches only the loopback publish on 8317, where the tailnet path never applies because it is bound to port 8318. That holds over plain HTTP and HTTPS alike.
  - A device is connected to the tailnet but uses another DNS server, with "Use Tailscale DNS" off. The page can then be rebound to this PC's tailnet IP, so it talks to CPA through tailscale serve as that device, with its keyless rights. Keep Tailscale DNS on for every allowed device. Never open the tailnet URL while Tailscale is off, and if you did on an untrusted network, clear that site's data on the device.

  Enabling Serve HTTPS, with the one-time admin link that `tailscale-serve.ps1` prints, removes the second case, because a hostile page cannot present the certificate. It also turns on the browser `Sec-Fetch` guard, which the plain-HTTP URL never triggers.
- **Same-origin content.** Anything served from the CPA origin, the panel and the plugin resource pages, acts with keyless admin rights. Installing a plugin is therefore equivalent to admin access. The panel changes only through a commit to this repository and a rebuild (`update-panel.ps1`, then `up.ps1`): a release published on the panel fork never reaches a running server, and neither does a file left in `static\`.

### What exposure-check.ps1 verifies

Exposure: every port of the cpa container is published on 127.0.0.1; nothing listens on `0.0.0.0` or a LAN address for 8317, 54545 or 1455, and 8318 listens on Tailscale addresses only, not even on loopback; this PC's LAN addresses cannot reach 8317 or 8318; Funnel is off; tailscale serve has exactly one web handler on port 8318, `/` to `http://127.0.0.1:8317`, keyed to the current MagicDNS name, and no raw TCP forward reaches CPA; both health URLs answer 200.

Passwordless: the Docker gateway is inside `server.trusted-proxies`; `allowed-hosts` holds the current FQDN with port 8318 (a bare FQDN is reported as written by an older `tailnet-trust.ps1`, and a block that is on with empty `allowed-hosts` and `allowed-devices`, the template's, is a SKIP rather than a stale name); over the tailnet the keyless session probe is 200 (SKIP when this PC is not in `allowed-devices`), the same request without a signal is 401, and with `Origin: http://evil.example` it is 401 or 403; direct `http://127.0.0.1:8317` without a key is refused whatever `allow-local` says (`allow-local` on is a WARN: it trusts nothing in the container), and forged tailnet headers or a foreign `Origin` there are refused; so is a direct request with the tailnet name as `Host` (on 8317 or without a port), a listed `X-Forwarded-For` and `X-CPA-Keyless`, which is what a DNS-rebinding page would send; with `allow-local` on, a throwaway container trusted as local is a FAIL. A failed keyless probe lists its preconditions, `management.allow-remote` included. It reads the live config with the management key, sends no wrong key, and changes nothing.

## Sidecar lifeline

Upstream stops a server started with `-password` 10 seconds after the last authenticated `GET /keep-alive`, so the process that started it has to ping it every few seconds, and loses it after a 10-second stall of its own. With `-lifeline-stdin` that process holds the server's stdin instead:

- The server shuts down gracefully, as on SIGTERM, when stdin reaches EOF (the supervisor closed it, or exited and the OS closed it) or reads the line `shutdown`, or `shutdown planned` for a planned stop, which starts no refresh more and waits for those in flight up to their own limit ([No refresh is lost](#no-refresh-is-lost)). Surrounding whitespace and a trailing CR are ignored; other lines are ignored with a warning. On Windows, where a parent cannot send a console child a signal, this is the graceful way to stop it.
- **The listening line.** The moment its API listener is bound, before it accepts a connection, the server prints `lifeline: listening on <address>` on stdout (`127.0.0.1:8317`); when it cannot bind, `lifeline: cannot listen on <address>: <error>`, and it exits. Only this process writes to the pipe its supervisor reads, so a supervisor that waits for the line never sends anything to a port another program took first, and needs neither polling nor `/healthz`.
- `/keep-alive` has no idle limit. It answers 200 to the local password and 401 to anything else, as upstream. It also answers a challenge, the header `X-CPA-Lifeline-Challenge: <22 to 128 base64url characters>` with no credential, with `{"status":"ok","proof":"<proof>"}`: base64url (unpadded) HMAC-SHA256 keyed by the local password over `cpa-lifeline-proof/v1`, the server address the request reached (`127.0.0.1:8317`, `[::1]:8317`) and the challenge, one per line. A supervisor that compares it with its own computation, in constant time, knows the process on the port holds the password it handed over, without ever sending it: another program on the port, which answers 200 to anything, has no proof, and a proof from a server on another port names that port. Challenges are answered only on loopback (403 otherwise), never to a request that carries `Origin` (403), and with `Cache-Control: no-store`. `internal/api.LifelineProof` computes it.
- Without `-password` there is no `/keep-alive`, as upstream.
- Connect stdin to a pipe the supervisor keeps open. With stdin at `NUL` or `/dev/null` the server stops at once.
- It ignores broken pipes (SIGPIPE, outside Windows): a server that outlives its supervisor (draining its refreshes after a planned stop or a crash of the supervisor) logs to stdout and stderr nobody reads any more, and Go ends a program writing to a broken pipe on either with SIGPIPE, mid-drain. Ignored, such a write fails, and the log drops it (round 15 of Anvil's convenience audit, A/B's F6).

**`-password-stdin`** reads the local password from the first line of stdin instead of `-password`, whose value other local users can read from the process list on Linux (`/proc/<pid>/cmdline`) and macOS. The line ending (LF or CRLF) is not part of it; an empty, blank or over-long (4 KB) line, or stdin ending first, stops the server with exit code 1, and so does `-password` given too. With `-lifeline-stdin` the rest of stdin is the lifeline, read from the same buffer, so a supervisor may write the password and later lines at once.

A supervisor can tell whether a build has all of this from its help output: `-h` lists `-lifeline-stdin` and `-password-stdin`. They came together: a build that lists `-password-stdin` also prints the listening line and answers challenges. A build that also lists `-auth-files-key-stdin` takes the auth files' key on the line after the password ([Sealed auth files](#sealed-auth-files)).

The flags are off by default and change nothing else. The Docker deployment does not use them.

## Sealed auth files

`-auth-files-key-stdin` keeps the credentials in `auth-dir`, the `*.json` token files, encrypted at rest with a key a supervising process hands over on stdin. The Anvil app uses it, with a key derived from its data folder's key, which the OS keystore protects while its cloud is set up. Without the flag nothing changes but the atomic writes below.

- **The key** is the line after the password line under `-password-stdin`, or the first line without it: 32 bytes in base64url without padding. It is never on the command line or in the environment, and lives in memory only. A missing, empty or malformed line stops the server with exit code 1, and the error never shows the line.
- **The format.** A sealed file is one line, `cpa-sealed-auth.v1.<nonce>.<ciphertext>`, both base64url: AES-256-GCM with a fresh 96-bit nonce at every write, over the file's JSON. The associated data is `cpa-sealed-auth.v1`, a newline and the file's base name in Unicode NFC and lower case (the forms Windows and macOS give one file), so a sealed file opens only under its own name: moved or copied to another one, it is refused like a changed file. It is never valid JSON, so code that reads it as JSON fails instead of taking it for a credential. The names stay `*.json`: they are the credentials' IDs.
- **Writes.** Every write of an auth file goes through `internal/authseal`: each provider's token storage, the store's metadata saves (refreshes, status changes), uploads, field changes, and plugin saves. The content goes to a temporary file beside the auth file (`.<name>.<random>.tmp`, owner-only, synced), which is renamed over it, and the folder is synced after the rename (but on Windows), so a kill or a power cut mid-write leaves the old file or the new one, never part of a credential. That holds with or without a key; without one the file is the plaintext JSON as before. The replaced file keeps its creation time on Windows (`SetFileTime`) and macOS (`setattrlist`); Linux lets no program set it, so there a rewritten file's creation is its last write. On Windows a rename over a file that another handle holds open without sharing its deletion (Go's `os.Open`, which the watcher reads with) is refused, so the write tries again for about 1.7 s.
- **Reads.** Every read of an auth file opens a sealed one with the key and takes a plaintext one as it is: the store, the watcher and its synthesizer, the management routes, the plugin host and the CLI logins. The watcher hashes the plaintext, so a sealed rewrite of the same JSON, with another nonce, is no change. A sealed file that does not open (no key, another key, changed, renamed) is logged by name and not loaded, and the server never rewrites or removes it on its own; a sign-in or an upload of that account replaces it.
- **At start**, before anything loads them, every plaintext `*.json` file in `auth-dir` and its subfolders is sealed in place, atomically and keeping its creation time, so adding the key loses no sign-in. A file that is not JSON, a link, and a sealed file this key cannot open are left as they are, each logged by name. A plaintext file placed there while the server runs is read as it is, and sealed at its next write or the next start.
- **The management API** answers as before: an upload takes JSON and stores it sealed, a download answers the JSON, and the listing reports `account_uuid` too (a Claude account's), which a supervisor used to read from the file itself.
- **Only with the file token store.** The git, object and Postgres stores (`GITSTORE_*`, `OBJECTSTORE_*`, `PGSTORE_*`) mirror the files elsewhere as they are, so with one of them the key stops the server at start.
- **Without the key** (the default, the Docker deployment) the server reads and writes plaintext as upstream does. It does not load a sealed file it finds, logs it, and leaves it alone. It keeps working rather than refusing to start: a deployment without a supervisor has no key to hand over, and plaintext is all it can keep; a supervisor that holds a key always passes it, and the Anvil app refuses a build whose help does not list the flag.
- **The watcher.** On Windows a rename over a file raises a remove event for it, then a create. Upstream's watcher ignores a second remove of a file within a second, which swallowed a real removal right after a write; a remove is now debounced only while the file is still there.

What it protects: a copy of `auth-dir` (a backup, a sync tool, a bug report) or a program that reads files reveals no token without the key. What it does not: anything that can read the key where the supervisor keeps it, or this process's memory, can open the files, as it can use them.

## OAuth redirect port

`GET /v8/management/oauth/auth-url?provider=claude|codex|antigravity&redirect_port=<port>` (and the deprecated `/v0/management/anthropic-auth-url`, `codex-auth-url` and `antigravity-auth-url`, which share the handlers) puts a loopback redirect on that port into the authorize URL, and the same redirect into the token exchange, which the provider requires. A caller that runs its own callback listener on a port the OS picked for it, such as a desktop app's sidecar supervisor, then never collides with another program holding the provider's fixed port (this deployment publishes 54545 and 1455 itself, and `codex login` takes 1455). Without the parameter nothing changes.

| Provider | Redirect for `redirect_port=<port>` | Why this form |
|---|---|---|
| Claude | `http://localhost:<port>/callback` | What Claude Code itself sends: its own listener binds `127.0.0.1` on port 0, the OS picks the port, for every sign-in, with the same client id. |
| Codex | `http://127.0.0.1:<port>/auth/callback` | auth.openai.com accepts any port only for the loopback IP literal (RFC 8252 §7.3). `localhost` with a port other than 1455, `[::1]`, another path or another host answer `invalid_authorize_request`. |
| Antigravity | `http://localhost:<port>/oauth-callback` | The fixed redirect's form on another port, as upstream's own `--oauth-callback-port` sends it: Antigravity's client is an installed application's, whose loopback redirects Google accepts on any port. |

- A value that is not plain decimal digits from 1 to 65535 answers 400 `invalid redirect_port`, and so does an empty one. With `is_webui` it answers 400 too: that flow's callback forwarder listens on the fixed port.
- The router never listens on the port; the caller does, and hands the code to `/v8/management/oauth/callback` as before.
- A caller can tell a router without the parameter (upstream, or an older fork) from the returned URL: its `redirect_uri` still names the fixed port.

Evidence (2026-10-13, no sign-in and nothing submitted: each authorize URL a throwaway router returned was loaded in headless Chrome 154 with a fresh profile, only `redirect_uri` changed, and the page it settled on was read): for Codex, `localhost:1455`, `127.0.0.1:1455` and `127.0.0.1:<random>` reached the "Welcome back" sign-in page, while `localhost:<random>`, `[::1]:<random>`, `localhost:1455/other`, `127.0.0.1:<random>/other` and `https://example.com/auth/callback` got `{"error":{"code":"invalid_authorize_request"}}`. claude.ai checks nothing before sign-in (the non-loopback control also reached its sign-in page), so for Claude the evidence is Claude Code 2.1.296 itself, whose OAuth listener starts with `listen(0, "127.0.0.1")` and sends `http://localhost:${port}/callback` in both requests. The app's `scripts/probe-oauth-redirects.ts` repeats the check.

### Where no loopback redirect is caught

A caller whose browser reaches no listener of the router's computer (Anvil's phone, signing in for
one of the account's computers; round 4 of Anvil's convenience audit, F4: it pasted the address of
the page that failed to load) has Claude's code page (`provider=claude&manual_redirect=1`): the
authorize URL and the token exchange take `https://platform.claude.com/oauth/code/callback`
(`claude.ManualRedirectURI`), where claude.ai sends the browser after the consent and which shows
`code#state` to copy. Claude Code itself sends it where its listener cannot be reached (its
`MANUAL_REDIRECT_URL`, read in the native bundle that `@anthropic-ai/claude-agent-sdk` 0.3.296
ships, with the same client id). The caller hands the code and state to `oauth/callback` as any
other. With `redirect_port` or `is_webui`, or another value, it answers 400.

ChatGPT has no such page for this client. OpenAI's device code was tried and taken out
(2026-12-01, the attack on that round): it works only once the person turns on "device code login"
in their ChatGPT security settings, or a workspace admin allows it, so it could be a dead end with
no way round it on a phone. A ChatGPT sign-in there pastes the address as before.

## Codex response.interrupt

What Codex 0.163.0 does ([`responses_websocket.rs`](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-api/src/endpoint/responses_websocket.rs#L738-L828), [`turn.rs`](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/core/src/session/turn.rs#L2730-L2758), [`common.rs`](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/codex-api/src/common.rs#L412-L429)):

- **When new input arrives while a response streams** (`turn/steer`), with its instant interrupt (`features.instant_interrupt`, on by default in 0.163) and a model whose catalog entry sets `use_responses_lite` (this router's Codex catalog sets it for the current models), it sends `{"type":"response.interrupt","response_id":"<id from response.created>","mode":"discard_partial_items"}` on the same socket. It then reads that response until it ends, ignoring any acknowledgement, and sends its next `response.create` there with `previous_response_id`. If nothing comes back, it waits for the response to end on its own. Its own tests model the backend's answer ([`pending_input.rs`](https://github.com/openai/codex/blob/rust-v0.163.0/codex-rs/core/tests/suite/pending_input.rs#L1242-L1352)): `response.interrupt.accepted` with the `response_id`, optionally `response.output_item.interrupted`, then `response.incomplete` with `incomplete_details.reason: "interrupted"`, which Codex takes as the response's completion.
- **An `error` event** with a status, read at any point, fails the request being read, the next one included.
- **Stopping a turn** (`turn/interrupt`) sends no frame: Codex drops the stream and closes its socket.

The router rejected the frame with `{"type":"error","status":400,"error":{"message":"unsupported websocket request type: response.interrupt",...}}`. Without `upstream.codex.response-steering`, which Anvil does not set, the handler read the client socket only between responses, so the interrupt waited until the response it was meant to stop had run to completion, and the rejection then failed Codex's next request and the turn. With steering on, the duplex rejected it at once. Now:

- **One reader owns the client socket, in both modes** (`devyre_responses_socket.go`). It handles each `response.interrupt` as it arrives and queues every other frame as before. A client that closes its socket mid-response, as Codex does on a stop, cancels the request at once, so the router closes the upstream socket, which ends the response. Without steering this used to wait until a later write to the client failed.
- **Forwarded while its response runs.** The session's upstream reader follows which response runs on its socket, from `response.created` to its terminal event (`devyre_codex_interrupt.go`). An interrupt naming that response is written to that socket, unchanged, on the credential that socket belongs to. Upstream answers it, and its acknowledgement and the response's end reach the client like any other event.
- **Otherwise answered here, never with an error, and never written upstream**, since between requests nothing reads upstream's answer for the client and it would arrive as the first event of the client's next request. An interrupt for a response that already ended on the socket, which is the race Codex is in when the response finishes as it decides to interrupt, gets `{"type":"response.interrupt.accepted","response_id":"..."}`: the response has stopped, all the interrupt asked for. One for a response the socket never ran, or before any response, gets `response.interrupt.failed` with `error.code: "response_not_in_progress"`. Codex ignores both while it drains a response; a client that waits for the acknowledgement keeps the socket on the first and retires it on the second.
- **A disabled credential.** Like `response.steer`, the interrupt is not written to an account that is no longer enabled, and the connection fails, so the client starts again on an enabled one.
- **The interrupted response's end.** `response.incomplete` now ends a response like `response.completed`; without steering it used to close the client socket. A response that ends without output after an interrupt this router forwarded passes through instead of becoming the empty-response failure.

With steering on, an interrupt that reaches the duplex's input is handled the same way, although the reader takes them first. A response from an HTTP (non-websocket) upstream cannot be interrupted: its interrupt gets `response.interrupt.failed` and the response runs to its end, which no longer fails the turn.

Evidence (2026-10-19, no account used): the real `codex app-server` 0.163.0, with `CODEX_HOME` in a temporary folder and a provider pointing at a router built before and after this change, against a local stand-in upstream (a Codex API-key credential with a `base-url` and `websockets: true`) that streams a 60-second answer and records every frame. `turn/steer` mid-answer: before, the interrupt never reached the stand-in, the answer streamed for 60 s and the turn failed with the 400 above; after, the stand-in received `{"type":"response.interrupt","response_id":"resp_2","mode":"discard_partial_items"}` in the same millisecond as the steer, the follow-up request came on the same socket, the turn completed 0.1 s after the steer, and the next turn used that socket too. `turn/interrupt` while the answer was silent: before, the router closed the upstream socket 20.4 s after Codex closed its own, when the stand-in next sent something; after, in the same millisecond.

## Codex account models

Upstream knows which models a Codex account may use only from its model catalog: `models.json`, embedded in the binary and replaced at runtime by a copy it downloads every three hours from a third party's repository (`raw.githubusercontent.com/router-for-me/models`, then `models.router-for.me`). A model OpenAI released after the build is unknown until that download succeeds. On a network where it fails (a filter, a failing mirror), the router answers such a model with `unknown provider for model`, and leaves it out of the list it gives Codex, while Codex itself, and the ChatGPT app, serve it. In November 2026 this build's embedded catalog lacked `gpt-6.1-terra` (released in late October) for every plan.

The Responses websocket made it worse. Upstream keeps every `model_not_found` from the client there (`clienterror.IsRequestFault` reads one as a credential's capability gap, which another credential may not have), so the router closed the socket without a frame. Codex 0.163 reported `stream disconnected before completion: WebSocket protocol error: Connection reset without closing handshake`, reconnected five times (about seven seconds), fell back to HTTP and only then showed the reason, as raw JSON. It also warned `Model metadata for <model> not found`, since the list it read lacked the model.

Now:

- **What OpenAI lists for the account.** For every enabled Codex OAuth credential the router asks OpenAI what Codex asks, `GET <codex base>/models?client_version=<v>`, with the credential's token and the identity headers, proxy and TLS client of every Codex upstream request (`DevyreFetchAccountModels`). The answer is what the credential serves: the plan's catalog models it lists (described by the catalog), every model it lists that the catalog lacks (described by OpenAI's entry), and the router's own image models, which are served through the image tool and never in OpenAI's Codex list. The catalog's plan tiers are a third party's guess and were wrong: its tiers listed `gpt-5.5`, which OpenAI refuses for every ChatGPT account ("The 'gpt-5.5' model is not supported when using Codex with a ChatGPT account."), and its free tier `gpt-6.1-terra`, which OpenAI refuses for a free one (Vivy's account, 2026-11-09: Codex offered it, OpenAI answered 400 `model_not_found`, the router kept that from the websocket and the turn ended on reconnects and a 503). Before OpenAI has answered, or when its answer lists nothing, the catalog stands. OpenAI's entry also becomes the Codex client catalog's template for a model that has none, so Codex gets OpenAI's metadata for it.
- **For the version that asks.** OpenAI filters its answer by the client version (in November 2026 it left `gpt-6.1-sol` and `gpt-6.1-terra` out for 0.154.0 although both name 0.153.0 as their minimum), so the router asks with the newest version a Codex client named in `/v1/models?client_version=`, and `0.163.0` (`FloorClientVersion`) until one has.
- **When it asks.** Once at start; before a Codex client's model list, waiting for credentials that have no answer for that client's version yet (at most 10 s) and refreshing answers older than 15 minutes behind the list; before a list asked fresh (`Cache-Control: no-cache`, `handlers.ListAskedFresh`: Anvil asks so as its model menu opens and when the person checks again), asking every credential again and waiting for the answers (at most 10 s), unless a lookup ended within the last minute (`Refresh`, `devyreCodexModelsFreshGap`). Without it a model OpenAI makes available reached a list only once the answers were 15 minutes old, and then the list after the one that refreshed them: on 2026-12-11 OpenAI's answer for an account at 19:29 UTC lacked `gpt-6.3-astra`, released that day, and stood until 19:44, and OpenAI's next answer, at 19:49, listed it; and when a request names a model no credential serves, waiting for a running lookup or starting one unless one ended within the last minute, then looking the model up again. One lookup runs at a time and every caller shares it. A credential whose lookup fails keeps its last answer and is not waited for again within the minute; only the failure's status is logged, never the body. A lookup refused for good (below, "Pending") is warned of once a launch for each credential, and said at debug after (one account's 403 warned about 380 times a day), and an inference-only credential's first lookup in a launch says its status and how many models it named (`a long-lived token's first lookup here`): whether such a token may read its account's list is what the first real one tells.
- **A model no list names, sent on trial** (Anvil's round 5 audit, finding 3). A credential whose list Anthropic refuses for good (a 401 or 403 counted as its answer, below, or its reads held) stands on the catalog alone, so a model Anthropic released and the catalog lacks was refused as unknown for its account before any account was asked, whatever Anthropic would have answered. Such a model, of Claude's family (`claude…`), no registration serving it and no list pending, is now registered on trial for the credentials whose list is refused (`devyre_claude_model_trials.go`, on the trials both providers share, `devyre_model_trials.go`), as Anthropic's entry would describe it, and the request goes to them: Anthropic's own answer decides. Served, it is kept for the launch. A 404 takes it back from that credential, as the request's own answer, never the credential's 12-hour hold of the model (a result policy, `devyreTrialResult`); once every credential it was sent to said so, it is not sent on trial again for 15 minutes, and is refused as unknown meanwhile. Where every list is shown, a model none names is refused as unknown, as before: those lists are Anthropic's answer.
- **And OpenAI's, the same way** (Anvil's round 13 audit, A/B's F2). A ChatGPT account whose catalog OpenAI refuses for good (`devyreDefinitiveRefusal`), or lists empty, stands on the third party's catalog alone, and a model that catalog lacks was refused as unknown for good: in December 2026 the embedded catalog lacked `gpt-6.1-terra`, `gpt-6.2-sol` and `gpt-6.2-astra`, so a restart before the remote catalog landed, or a model it does not list yet, ended a session on "Choose another model". Two things now, in `devyre_codex_model_trials.go`. While the remote catalog is on its way (`registry.RemoteCatalogLoading`: its updater runs and no download was taken yet), a credential standing on the catalog alone keeps the Codex lists pending, at most the backstop (90 s, `devyreCodexCatalogWait`) from the start: a model refused meanwhile is refused as passing (`models_not_known_yet`, asked again within 5 s), and one the remote catalog lists is served once it lands. Past that, a model of OpenAI's families (`gpt…`, `codex…`, `o3` and the like: `handlers.ModelFamily`) that no registration serves is registered on trial for the credentials standing on the catalog alone (described by the catalog where it knows the model, else by its id), and OpenAI's own answer decides: served, kept for the launch; OpenAI's words for a model it does not serve the account, naming it ("The '…' model is not supported when using Codex with a ChatGPT account."), or a `model_not_found` code, on a 400 or a 404 (`devyreCodexModelRefused`), take it back from that credential as the request's own answer, and once every credential it was sent to said so, it is not sent on trial again for 15 minutes. Anything else is the request's own fault and takes nothing back: OpenAI words a parameter or a tool it refuses for a model alike ("Unsupported value: 'low' is not supported with the '…' model."), which the first match took for the model's refusal (the round's review).
- **The efforts Codex can choose.** For an exact model served only by Codex, the complete entry OpenAI returned for the requesting client version supplies the levels, descriptions and default, even for a model in the static catalog. Explicit model constraints still apply. A different client version, legacy client, mixed provider or missing entry keeps the client's compatibility filter. Applying that filter to OpenAI's own answer removed Persistent from GPT-6.3 Astra before the menu saw it, even after the router could forward the request.
- **The selected account governs native requests.** The plan catalog can list a model with only fixed efforts after OpenAI already offers additional modes. On 2026-12-12 it listed GPT-6.3 Astra without the update flag. The picker offered Persistent but the request failed before reaching OpenAI. Both registration and the per-attempt OAuth lookup now use the selected account's boolean `supports_reasoning_effort_updates` for the execution model, including retries and continuations. An absent or malformed field leaves the plan's value intact. API-key models retain their configured capabilities. No extra fixed level or substitution is needed.
- **A model OpenAI lists before any catalog is served as Codex asks for it.** OpenAI's entry says whether the model takes effort updates within a turn (`supports_reasoning_effort_updates`, Codex's `configuration_update` items), and its description carries that as a catalog model's `support_configuration_update` does (`SupportConfigurationUpdate`). With it a native Codex request reaches OpenAI as Codex sent it, its effort and updates unjudged (`thinking.applyThinking`): Codex resolved them against the same entry, and names some on the wire otherwise than the entry lists them. Before, such a model's description lacked it, so the router judged the effort against the levels it had learned and dropped the updates. On 2026-12-11 OpenAI released `gpt-6.3-astra`, which no catalog had yet, with a `persistent` level that Codex 0.177 sends as the Responses API's `disabled`: a turn at it was refused (`level "disabled" not supported, valid levels: low, medium, high, xhigh, max, persistent`), and an effort chosen within a turn was lost.
- **A model nobody serves is answered.** The router's own `unknown provider for model` answer is decided before any credential is asked, so no reconnect or rotation can change it. It is now a type of its own (`UnroutableModelError`), and the websocket sends it as an `error` event with status 400 and closes, as it does for other request faults. A `model_not_found` from an upstream credential still stays silent, as upstream decided.

- **A failed catalog download is tried again soon.** Upstream downloads each remote catalog once at start, then every three hours whether or not that worked: a router started before its network is up (at sign-in, a laptop waking) served the embedded catalog for three hours, and logged only `startup model refresh: fetch failed from all URLs, keeping current data`. A failure is now tried again after a minute, doubling up to the three hours (`devyreRefreshLoop`). Evidence: a router started with its only way out (a proxy) down, which came up 20 s later, logged "model: trying again in 1m0s" and took the remote catalog a minute after the start; the build before waited three hours. This keeps every provider's catalog current where the download works at all; where it never does, Codex is served from OpenAI as above, and the others keep the embedded catalog.

Evidence (2026-11-09): the real `codex exec` 0.163.0 routed as Anvil routes it (`model_providers.<id>` with `supports_websockets=true`), against a router started with `-local-model`, the state a failed catalog download leaves, and a credential made from a real ChatGPT login with a dummy refresh token. Before: `Model metadata for gpt-6.1-terra not found`, five reconnects on `Connection reset without closing handshake`, and the turn failing after 6.5 s on `unknown provider for model gpt-6.1-terra` over HTTP. After: the router's list carries `gpt-6.1-terra`, the turn on it answers over the websocket in 4.6 s without a warning, and a model OpenAI does not list fails in 0.6 s with the 400 above, without a reconnect.

## Claude account models

The same catalog is all upstream knows of a Claude account's models, and it lags Anthropic's releases twice: the third party adds a model some time after its release, and the router takes the change at its next download, up to three hours later. Claude Fable 5.2 was released on 2026-11-09; the catalog listed it at 19:07 UTC that day, and until the router's next download it answered `unknown provider for model claude-fable-5-2` and left the model out of its own `GET /v1/models`, while Anthropic served it to every account. Anvil builds its Claude model menu from that list, so it did not offer the model at all.

Now, as for Codex:

- **What Anthropic lists for the account.** For every enabled Claude credential that reaches Anthropic itself (a subscription, or an API key with Anthropic's base URL) the router asks Anthropic `GET <base>/v1/models?limit=1000`, every page, with the credential's own token (a subscription's with the `oauth-2025-04-20` beta, as Claude Code's own model-capability lookup asks), through the credential's proxy and TLS client (`ClaudeExecutor.DevyreFetchAccountModels`). Every model it lists that the catalog lacks is added to what the credential serves, described by Anthropic's entry: its display name, context window (`max_input_tokens`), output limit, image input and effort levels. The levels are every key of `capabilities.effort` Anthropic reports supported (`EffortLevels`): the five it reported by December 2026 (`low`, `medium`, `high`, `xhigh`, `max`) in that order, then any other by name. Only those five were read before, so a model released with a level beyond them would have had Claude Code's request at it refused as a level the model lacks until a build named it (Anthropic added `xhigh` after its first levels; OpenAI released `gpt-6.3-astra` with a new level on 2026-12-11, "Codex account models"). The catalog's own models stay: its ids include dated and older names Claude clients still send, which Anthropic's list may name differently, so the answer only adds. A key for another gateway is not asked (its models are its own), and a credential with a configured `models` list keeps that list.
- **When it asks.** Once at start; before a Claude client's model list (`GET /v1/models` with `Anthropic-Version` or a `claude-cli` agent), waiting for credentials that have no answer yet (at most 10 s) and refreshing answers older than 15 minutes behind the list; before such a list asked fresh, asking again and waiting, once a minute at most, as for Codex (`Refresh`, `devyreClaudeModelsFreshGap`); and when a request names a model no credential serves, waiting for a running lookup or starting one unless one ended within the last minute, then looking the model up again. One lookup runs at a time and every caller shares it. A credential whose lookup fails keeps its last answer and is not waited for again within the minute; only the failure's status is logged, never the body.

## When the accounts' models are known

The router learns each account's own models from its provider (the three sections above and below), and until an account has answered in this launch the router does not know every model it serves. On 2026-11-27 Anvil's router started with no network yet: every Claude account's lookup failed (`could not ask Anthropic`), the catalog's download too, and for the minute until it asked again it listed its catalog without Claude Fable 5.2 and refused it as `unknown provider for model`; a session continued on Fable right then failed on "Choose another model", and so did two messages queued behind it.

- **Pending.** Each learner says whether an enabled credential it asks has no answer in this launch (`claudeaccountmodels.Pending`, `codexaccountmodels.Pending` for a client's version, `antigravityaccountmodels.Pending`; an optional interface beside `Learner`, so a learner without it is never pending). A lookup the provider refused in a way asking again cannot change (`executor.DevyreModelListRefused`, a 4xx but 408 or 429, for a credential with no answer yet) counts as an answer with no models of its own: a revoked account never keeps every unknown model pending. A refusal of the credential itself (401, 403) counts so once it is known not to be passing, one rule for both learners (`devyreDefinitiveRefusal`, `devyreJudgeLookup`): its reads are held (the API refused them with its token, renewed once and refused again: "A read the API refuses"; a lookup made while they are held asks nothing), its token's scope reaches no reads (`coreauth.InferenceOnly`: a long-lived Claude token, `user:inference` alone, for which Claude Code itself reads no list: its model-capability lookup is compiled off in its public builds, and its bootstrap call answers 403 without the profile scope, which it reads as expected), a request through it has succeeded in this launch (`devyreRequestServed`: its in-memory `Success`; the account works and may not read its list), its sign-in ended (`coreauth.DevyreSignedOut`: its last error a 401 or an invalid grant), or every lookup from its first in this launch on was refused, once the backstop has passed since that first one (`devyreRefusedLookups`: it may never serve a request). A refusal of a token that has run out says nothing at all (`devyreTokenRanOut`): it is no answer, unless the sign-in ended, and does not count toward the backstop, however long the token endpoint keeps failing to renew it (a 5xx or a 429 past the backstop at a start). At a router's start on 2026-11-27 every Claude lookup answered 401 while requests on the same tokens worked five seconds later (tokens that had run out): an answer then would have made the list known without those accounts' own models. Anvil's round 3 audit (F5) found one Claude account's 403 on every lookup keeping Claude's lists not known for the whole launch, the menus settling, a model nobody serves passing for half an hour; round 12 (A/B's F2) found a 401 doing the same where requests worked, and Claude's learner keeping a credential whose reads were held pending where Codex's counted it answered, so a Claude model the catalog lacks waited "for the model list" until a restart. Such a credential stands on its catalog, and a Claude model no list names goes to it on trial ("Claude account models"). A network failure, a time-out, a 429 or a server error stays pending.
- **From the start.** The service opens its port before it starts the learners (`Run`: the management API answers at once), and a learner not yet installed says nothing; on 2026-11-30 11:47:53Z a list read then lacked every Claude model and said it was known, and a request was refused as unknown (Anvil's round 3 audit, F1). The start holds every model pending, of every family, from before the port opens (`handlers.DevyreAccountsModelsStarting`) until the learners are installed and their first lookups started (`devyreStartAccountModels`, `handlers.DevyreAccountsModelsStarted`); each credential the start loaded is unanswered from then until its lookup answers, and its answer registers its models. Readiness stays the port's: holding it for the lookups would hold the accounts' management behind the network.
- **Asked again soon.** A credential with no answer is asked again after 10 s, not after the minute (`devyreClaudeModelsPendingGap`, `devyreCodexModelsPendingGap`): by a request for a model no credential serves (`Resolve`) and by a client's model list (`Ensure`). Antigravity keeps its minute.
- **A passing refusal.** A request for a model no credential serves while one of the model's provider is pending (`handlers.ModelsPending`: Claude's for a `claude` model, Codex's for a `gpt`, `o<digit>` or `codex` one, Antigravity's for a `gemini` one, every provider's for a model of no family they name; a Codex credential with no answer says nothing of a Claude model) is refused as passing, never as unknown: 503 with the code `models_not_known_yet`, its `retry_seconds` and `Retry-After` when the next lookup is due (`handlers.ModelsNotKnownYetError`, from `getRequestDetailsWithOptions`). The Responses websocket sends it at once, as it does the unknown model's answer. Claude Code retries a 503 by itself; Anvil reads one it gave up on as passing (its providers/errors.ts `isModelsNotKnownYet`) and takes the session up once the model is listed.
- **The lists say so.** `GET /v1/models` answers `X-Models-Known: true` once every enabled credential of the accounts it lists has answered in this launch, `false` while one has not: a Claude client's list for the Claude accounts, a Codex client's (`client_version`) for the Codex accounts at that version, the list every other client gets for all of them. A client reads a list without the header as a router older than it (Anvil then waits out its 90 s backstop). Past the same 90 s after the router's launch (`handlers.ModelsKnownBackstop`) a list says `X-Models-Known: backstop` while a credential still has no answer: known for a start to go (one whose lookups keep failing would otherwise make every start that names a model the list lacks wait for it, every time), but not for judging a refusal, which may still be the passing one. A request for such a model is still refused as passing while the credential has no answer, and the client takes it up again until the credential answers or its own run ends (Anvil's second attack on the start race, R6: read as known, a start-up outage past 90 s was judged final after one look).

## Antigravity account models

Upstream knows an Antigravity account's models only from the same catalog, and its `antigravity` section names Google's internal ids (`gemini-4-neon-xhigh`, `gemini-3.8-flash-high`, `gemini-3.8-flash-tiered`). The agents that reach these accounts through the router speak the public Gemini API (`/v1beta/models/<name>:streamGenerateContent`) and ask for its names: Google Antigravity CLI 1.5.14 sends `gemini-4-neon`, `gemini-4-carbon` or `gemini-3.8-flash` with the chosen level in `generationConfig.thinkingConfig.thinkingLevel`, and Gemini CLI 0.70.0 sends whatever id it is given. Anvil bridged the two with a static `oauth-model-alias` table, which broke each time Google added or renamed a model, and a model the catalog had not caught up with was refused.

Now, as for Claude and Codex:

- **What Google lists for the account.** For every enabled Antigravity credential with an access token the router asks Google what Antigravity's own client asks, `POST <base>/v1internal:fetchAvailableModels` with the credential's project (`{"project":"<project_id>"}`, or `{}` without one). It is the request upstream's capability probe made, with its hosts (`base_urls`, `base_url`, else the daily Code Assist host, every one at once), token, `User-Agent` and proxy, and its answer carries the probe's web-search hints: for an account the router has an answer for that serves models, the probe asks nothing of its own; for one without (not asked yet, failed, or serving nothing) it runs as before. Once Google has answered, the credential serves the models it lists that are neither `disabled`, `isInternal` nor retired (`deprecatedModelIds`), nor the ids upstream's catalog generator skips. A partner's model (Anthropic's, OpenAI's) is served only under an id the Antigravity catalog already has and no other provider's catalog has: Google lists `claude-sonnet-5-5`, the Claude accounts' id, and Claude Code's requests for it must never reach Google. Each model is described by the catalog when the catalog knows the id, else by Google's entry: its display name, `maxTokens` as the context window, `maxOutputTokens`, image and video input, and thinking with its family's levels. Google Search is marked where `webSearchModelIds` lists a model. Before Google has answered, without an access token, or when the answer lists nothing, the catalog stands.
- **Gemini API names.** Beside its ids, which stay listed, the credential serves the names the Gemini API uses, worked out from the same answer (`antigravityaccountmodels.Routes`):
  - a family of `groupedModels` it serves a variant of, under the family's key (`gemini-4-neon`), with the variants' levels (`low`, `medium`, `high`, `xhigh`: the thinking suffixes without the dash), unless the key is itself a served id;
  - an id in no family that ends in `-minimal`, `-low`, `-medium`, `-high` or `-xhigh`, also under the name without it (`gemini-3.1-pro` for `gemini-3.1-pro-low`), when that name is neither served nor a family's key;
  - a retired id in `deprecatedModelIds` whose `newModelId` it serves (as an id or a name), under the retired id, served by the replacement, so a session pinned to a retired model keeps working.

  Only Google's own models get names: an Anthropic or OpenAI model keeps its id, since a name such as `claude-opus-5-5` belongs to the Claude accounts. A name an `oauth-model-alias` entry gives (in the config or on the credential) is left to that entry, and the excluded models apply to the names as to the ids. `GET /v1beta/models` and `GET /v1/models` list the names across accounts with their display names: the family's own (`groupedModels`, such as "Gemini 4 Neon"), else the default model's without its trailing level ("Gemini 3.1 Pro (Low)" lists as "Gemini 3.1 Pro").
- **Which model answers a name.** The Antigravity executor sends a request for a name to the id the account's names give for the level the request asks for: its thinking config (Gemini's `thinkingLevel`, OpenAI's `reasoning_effort`, the Responses API's `reasoning.effort`, Claude's `output_config.effort`, in any case) or a `gemini-4-neon(low)` suffix, which wins as it does for thinking. A level the name lacks reaches the nearest one it has, a tie going to the higher, so `xhigh` or `max` above its top reach its highest. Without a level (none named, `auto`, `none`, a budget) the family's `defaultThinkingSuffix` answers when the account serves it, else the `high` variant, else the highest. When the variant serves another level than the request names (`gemini-4-carbon` at `XHIGH` reaching `gemini-4-carbon-high`), the request's level, in its suffix or its body, becomes the variant's own, so the router's thinking check takes it as Google's variant does (removed instead where even that level would be refused, the variant's id carrying it); the body is rewritten in a copy, so another credential gets the request as it came. Otherwise the thinking config goes on as it was, and a request for an id, Google's or another provider's, keeps the check as it is. Names resolve per account, so a free account without Neon is never sent `gemini-4-neon`, and a configured alias, resolved before the executor, still wins.
- **When it asks.** Once at start; when a credential is registered (added, or changed: a refreshed token, another sign-in) without an answer for its current token, asking that credential alone; before a Gemini client's model list (`GET /v1beta/models`), waiting for credentials that have no answer yet (at most 10 s) and refreshing behind the list the answers older than 15 minutes or asked with another token; on its own for each answer 30 minutes old, since an answer can change under the same token (a model Google disables for a while); and when a request names a model no credential serves, waiting for a running lookup or starting one unless one ended within the last minute, then looking the model up again. One lookup runs at a time, asking up to four credentials at once, and every caller shares it. A credential whose lookup fails keeps its last answer and is not asked again within the minute with that token. Shutdown stops the learner: a lookup running then registers nothing. The log names what changed at info (the number of models served and their ids) and a failure as a warning with its status, never the body or the token.

Evidence (2026-11-21, no account used): the tests run against a stand-in for the Code Assist API that answers a fixture written from the `FetchAvailableModelsResponse` definitions in Antigravity 1.5.14's binary, with the ids upstream's catalog has from Google's answers (`gemini-pro-agent`, `gemini-3.1-pro-low`), for an account with Gemini 4 Neon and a free one without. Two accounts added through the service are each asked once by the learner, with their project, the capability probe asks only while an account has no answer, and neither asks again when they are registered again; `gemini-4-neon` with `thinkingLevel` `LOW` reaches the stand-in as `gemini-4-neon-low`, without a level as `gemini-4-neon-xhigh`, `gemini-3.7-flash` with `LOW` as `gemini-3.8-flash-low`, all on the account that serves them. Google's own answer for a real account has not been read yet, so the field names and the shape of `groupedModels` and `deprecatedModelIds` are the definitions' and await a live check; a thinking suffix written without its dash is read too.

## Embedded panel

The server answers `/management.html` from a copy of the panel built into the binary, `internal/managementasset/devyre_panel/management.html`: the release asset of [the panel fork](https://github.com/Devyre/Cli-Proxy-API-Management-Center), byte for byte. `panel.json` next to it records the version, the source and the sha256, and `go test ./internal/managementasset/` fails when the file and the record disagree.

- **Nothing is downloaded.** No release lookup, no fallback page, no update every 3 hours and no file under `static\`. Upstream's downloader stays in `updater.go`, so syncs merge cleanly, but it never runs. `disable-auto-update-panel`, `panel-github-repository` and GitHub tokens have no effect, and the panel fork can be private. A `management.html` that an older build left in `%USERPROFILE%\.cli-proxy-api\static\` is ignored and can be deleted.
- **Responses.** `Content-Type: text/html; charset=utf-8` and the anti-framing headers as before, plus the sha256 as a strong `ETag` with `Cache-Control: no-cache`: a browser revalidates and gets a 304 until the binary changes. At start the log names the panel, for example `management panel: the embedded v1.25.3-devyre.2 (sha256 71a9e04b...); never downloaded`.
- **Override.** When upstream's `MANAGEMENT_STATIC_PATH` names an existing file, or a folder holding `management.html`, that file is served instead, as it is. It is never downloaded or updated, and while it is missing the embedded panel answers. Use it to try a panel build without rebuilding the server. The deployment does not set it.
- **Without the panel.** `go build -tags devyre_nopanel ./cmd/server` leaves it out, about 3 MB less, for embedders that turn the control panel off, such as a desktop app's sidecar: `/management.html` then answers 404 (unless the override names a file). The default build and the Docker image include it. `disable-control-panel: true` answers 404 in either build.

**Refresh it** with `devyre\scripts\update-panel.ps1`, for the latest release, or `-Tag <tag>`. It downloads `management.html` with your own `gh` login, refuses it unless it matches the sha256 digest the release lists and is an HTML page, and rewrites `management.html` and `panel.json`. `-Clone <path>` builds a local clone of the panel fork instead, the way its release workflow does (`bun install --frozen-lockfile`, then `bun run build` with `VERSION` set to the clone's `git describe`). The clone must have no uncommitted changes and reach a `v*-devyre.*` tag; the record then names the commit. The script never commits: run the panel tests it prints, review the diff, commit with `feat(devyre): embed panel <version>`, and run `up.ps1`.

## A build for tests

`go build -tags devyre_nopanel,devyre_standins ./cmd/server` makes a router for Anvil's seam tests, which run it as the app runs the shipped one (Anvil's `scripts/build-router.ts --stand-ins`; its carry test, `apps/server/src/router/carry.server.test.ts`, carries a long-lived token between three computers this way). It is never shipped: only that tag compiles `cmd/server/devyre_stand_ins.go`, which as the server starts:

- sends every request through `http.DefaultTransport`, `NewUtlsHTTPClient`, `NewAnthropicHttpClient` and the api-call to the stand-in whose origin, `http://127.0.0.1:<port>`, the test wrote to `devyre-stand-in` in the writable folder (`WRITABLE_PATH`), whatever host it names (one to this computer excepted): plainly, with the path, query, headers and body as they were, and the host it was meant for in `X-Devyre-Stand-In-Host` (`internal/standin`). With no such file, or one naming another computer, none of them is sent;
- resolves no name through DNS: `net.DefaultResolver` uses Go's own resolver with no server it can dial, so only the hosts file answers;
- drops the proxy variables from its environment, and adds `-local-model`, so the model catalogs are the embedded ones.

What that leaves: a client that builds its own transport (none on the paths the carry test takes), asked for a numeric address or for a name the hosts file maps to another computer, would still reach it.

In every other build `standin.Transport` hands back the transport it is given.

## Sync with upstream

Read [Upstream reviewed](#upstream-reviewed) first: since 2026-11-03 upstream's code reads and writes
JSON with moego, so a merge takes that too, and what is wanted from it is taken by hand, with gjson
and sjson. The steps below are for a merge.

1. Run `devyre\scripts\sync-upstream.ps1`. It requires a clean tree, fast-forwards `main` from `origin`, creates `sync/upstream-YYYYMMDD` and merges `upstream/main`. It then runs the checks: `gofmt -l`, `go build ./cmd/server` and `go build -tags devyre_nopanel ./cmd/server`, `go test ./...`, and `go test -tags devyre_nopanel ./internal/managementasset/ ./internal/api/ -run DevyrePanel`. It never pushes.
2. If the merge conflicts, resolve the conflicts at the hotspots above, keeping upstream's behavior plus our hunks. Commit the merge, then run the checks by hand. `go test ./internal/api/ -run T3Hub` must stay green. Code the merge adds that reads or writes an auth file must go through `authseal.ReadFile` and `authseal.WriteFile` ([Sealed auth files](#sealed-auth-files)): look for new `os.ReadFile`, `os.WriteFile`, `os.Create` and `SaveTokenToFile` on auth paths in the diff.
3. Push the branch and open the PR against the fork, never against upstream:
   `gh pr create --repo patchforgeai/CLIProxyAPI --base main --head sync/upstream-YYYYMMDD`.
4. Merge the PR, tag `v<upstream version>-devyre.<n>`, and run `up.ps1`.

The panel fork syncs separately in its own repository: merge `upstream/main`, check `chhoumann/dev` for ledger updates, run `bun run verify`, then tag `v<upstream version>-devyre.<n>` and push the tag; its release workflow publishes `management.html`. Then embed that release here with `devyre\scripts\update-panel.ps1 -Tag <tag>`, commit, and run `up.ps1`.

## Upstream reviewed

Upstream's `main` was read up to `d7cf8b619` (2026-12-28): 1,611 commits since the merge base
`d7914afde` (2026-10-03), 1,464 without merges. Every subject was read, and the diffs of some sixty
commits on the paths the Anvil app uses; the rest was judged by area, and both servers were run side by
side against local stand-ins. **It was not merged.** What helps was taken onto ours
commit by commit, on `sync/upstream-20261229`. Start the next review from `d7cf8b619`; the merge base
stays where it is, so `git log` goes on listing these commits as missing.

Why no merge:

- **Most of it is for providers the Anvil app does not route.** Of 870,960 added lines, 573,177 are
  tests and 277,905 Go code. Antigravity alone is some 201,000 of both, and Google accounts have
  not gone through this router since 2026-11-26. The Copilot and Google Ultra providers, plugins (ABI
  v2), the tunnel, the Home cluster and Sign in with ChatGPT are most of the rest.
- **Every JSON read and write moved to `github.com/MoeForge/moego`**, a pre-release (v0.1.0-alpha.6)
  with hand-written assembly, on the path of every request.
- **New behaviour that is on by default**: a `kv.db` in the auth folder, unsealed beside the sealed
  token files; a `server-id` written into `config.yaml`; a request to `registry.npmjs.org` at each
  start; compressed responses; `GET /v1/tunnel`, `POST /v1/decisions` and `POST /v1/audio/speech`.
- **It speaks in the client's name.** For a native Claude Code request it adds a prompt id, turn
  counters, `diagnostics`, five betas and a request class the client did not send
  (`704d76b3b`, `1fb379b7f`), to look like a client that reaches Anthropic without a router.
- **It meets the fork's own refresh, placement and cooldown code** in 205 conflict hunks over 83
  files, and in what merges cleanly beside them.
- **Its modules are older than ours**: govulncheck finds eight vulnerabilities its server reaches
  that ours does not (pion/dtls, golang.org/x/net, brotli, compress).

### Taken

| Upstream | How | What it brings |
|---|---|---|
| `888f23824` | picked | One line of 22 bytes to the router's port, from any program on the computer and with no key, ended the process: its RESP reader allocated whatever length it was told |
| `179d43dc7` | picked | Request log file names (the Anvil app keeps the request log off) |
| `4337f1f00` | picked | A path in the access log cannot forge a line |
| `808096799` | picked | A month's billing reset is not taken for a rate limit's end |
| `db1bab011` | picked | A per-minute limit is held for its own Retry-After, not until the window's reset |
| `e9c8769a7` | picked | Tool call ids another provider made (`functions.Bash:0`) in a form Claude takes, so a session can go on with Claude. Claude's part alone, not Devin's |
| `1e37b52b2` | picked | A config reload or an account's removal leaves the other sessions' Codex sockets open |
| `d31b61cb8` | picked | A Codex socket that ended says so to the request that takes it |
| `5dbd92a0e` | picked | A limit is kept when the client left as it came |
| `97dd9eec6` | picked | A Chat Completions client is told of a stream that closed early |
| `0ea4e1dcb` | picked | A provider that leaves `[DONE]` out: Codex's response completed, where it failed |
| `ee5225e16` | picked | A fork that failed leaves its parent's binding alone (`devyreBindingKeys` too) |
| `56eee6a4c` | picked | A closed HTTP/2 connection holds no account |
| `6876a2eb4` | by hand | Claude Code in a background session is Claude Code |
| `1fb379b7f`, `704d76b3b`, `53e6d28df` | by hand | The client's own headers passed on; none made up |
| `c59cd6c16` | by hand | A 405 refuses the request, not the key |
| `f4d3f0618` | by hand | A turn stopped mid-call does not send the context twice |
| `b2e9927fc` | by hand | `x-codex-exclude` and `x-codex-exclude-stream-fields` passed on |
| `c449529ec` | by hand | Tool calls without an index, for Claude Code |
| `99d1698f7` | by hand | One call at a time where the client asked for that |
| `6044c5d14` | by hand | Typed content parts, for Claude Code |
| `69637a662` | by hand | No empty thinking block |
| `d65cad05e`, `c3a6c7416` | by hand | The same for Codex, and calls cut at an early `finish_reason` |
| `d039fe22e`, `927ed3980` | by hand | Images Codex looked at, for a provider that takes text alone from tools |
| `d495e24cb`, `c2dfec28d` | by hand | A full context window ends an answer as cut |
| `dbe641f28` | by hand | On Linux and Windows: without it no replaced file was read on Linux (in a VM), and none but the first on Windows |
| `46c3467a2` | by hand | Five minutes without a frame |
| `9037d5430` | picked | A replayed item without the count another account refuses |
| `4f2e52709`, `f013eb662` | by hand | A truncated answer is no finished one |
| `b4e7dbd2c` | by hand | Haiku 5.5's effort setting keeps its beta |

### Kept as ours, where the two differ

- **Which Claude Code is native.** Ours goes by the request's form, any version; upstream takes
  2.1.321 and later patches of 2.1 alone, so a 2.2.0 would be rewritten as another client.
- **A refusal and `pause_turn` in a Responses reply.** Upstream ends a refusal as incomplete with
  `content_filter`: Codex 0.180 then sent the refused request six times. It ends `pause_turn` as
  completed with `end_turn: false`: against a stand-in that always pauses, Codex went on without end.
- **A provider's error in passing.** Upstream holds a custom provider's one key after one failed
  stream or one 400 for an empty credit balance, and answers "no auth available" in place of the
  provider's words. Ours keeps the first minute soft and passes the 400 on.
- **Refreshes, sign-in ends, placement, focus, cooldown resets, account models, the interrupt**: each
  is the fork's own (above), and upstream's answers other questions.
- **`developer` messages to a Chat Completions provider** stay `user`, which every one takes.
- **The User-Agent sent to a custom provider** stays the router's, not the client's, which names the
  person's system.
- **Connections to Anthropic are reused**; upstream opens one for each request.
- **The TLS hello to Anthropic** stays as it was. Upstream's `6a44d386e` and `04727dfc4` copy the hello
  of the Claude Code of today, field for field, and have no other use than to make the router's
  connection pass for the client's own. The app poses as no other client to a maker beyond what the
  owner chose (Anvil's `docs/DECISIONS.md` section 6, "Each maker's terms decide what the app does with
  its plan"), and Anthropic's terms forbid it. Taking them is the owner's to decide.

### Left out, worth another look

- `9a35fa12b`: Codex's `turn_rate_limit_exceeded` as a passing lack of capacity, with its Retry-After
  (29 files, across the conductor).
- `35af74f92`: a success that began before a cooldown no longer clears it.
- `86a1aabf0`, `f73e66ac2`: a failover and an upstream disconnect without closing Codex's socket. The
  fork ends the socket with a close frame, and Codex connects again.
- `6e7a1b294`: gzip request bodies on the Claude routes. Claude Code 2.1.358 sends none to a router.

## Rollback

- **Server image.** `docker images cpa-devyre` lists the builds. Run `docker tag cpa-devyre:<previous-sha> cpa-devyre:current`, then `devyre\scripts\up.ps1 -NoBuild`.
- **Routing only.** In the panel, set `routing.strategy` back to `round-robin`. It hot-reloads.
- **Panel.** Run `devyre\scripts\update-panel.ps1 -Tag <previous-tag>`, or `git revert` the commit that embedded the panel, then commit and run `up.ps1`. Rolling back the server image (above) also rolls back the panel built into it.
- **Clients.** Run `Disable-CpaPool`. In T3, use the "Claude Direct" instance or remove the proxy variables from the Claude instance.
- **Passwordless access only.** Run `devyre\scripts\tailnet-trust.ps1 -Disable`. Every request needs a key again at once; clients that send a real key keep working.

## Backup

Run `devyre\scripts\backup.ps1 -Destination <folder>`. It writes `config.yaml`, `auths\` and `secrets\` to a timestamped zip, and refuses destinations inside this checkout or the CPA home. The archive holds live OAuth tokens and keys: keep it on BitLocker-protected storage or encrypt it, for example with 7-Zip AES.

## Fork tests

```powershell
go test ./internal/api/ -run 'T3Hub|QuotaReadings|RoutingFocus|TailnetAuth|DevyreKeylessProxy|DevyreKeepAlive|DevyrePanel|LifelineProof|DevyreListenReport|OnlyWrongPasswordsCountTowardTheBan'
go test ./internal/cmd/ -run 'Lifeline|PasswordLine|ReportListen|TakenPort|KeyLine'
go test ./cmd/server/ -run 'LifelineStdin|PasswordStdin|AuthFilesKeyStdin|DevyreSealAuthDir'
go test ./internal/standin/
go test ./internal/testnetworks/
go test -tags devyre_nopanel,devyre_standins ./cmd/server/ -run TheBuildForTests
go test ./internal/authseal/
go test ./internal/auth/tokenrefresh/ ./internal/auth/claude/ ./internal/auth/codex/ -run "Refresh|Answers|Request|Transport|Unreadable|429|RetryAfter|Answer|OneRefresh|Longer|Devyre"
go test ./sdk/cliproxy/auth/ ./internal/api/handlers/management/ -run "DevyreA|DevyreTheV8|DevyreClaudes|DevyreEvery|DevyreANew|InvalidGrant|DevyreTheRotated|DevyreWhatAnother"
go test ./internal/runtime/executor/ -run DevyreClaudeLooks
go test ./sdk/cliproxy/auth/ -run "DevyreAFailed|DevyreAShutdown|DevyreTheSave|DevyreAFile|DevyreARefresh"
go test ./internal/authdir/ ./sdk/cliproxy/ -run "OneRouter|DevyreASecond"
go test ./sdk/cliproxy/auth/ -run "DevyreAccountsRefreshed|DevyreTheSpread|NextRefreshCheckAt|Wake"
go test ./sdk/cliproxy/ -run "DevyreTheNetwork|DevyreAFolder"
go test ./internal/watcher/ -run Devyre
go test ./sdk/auth/ -run Devyre
go test ./internal/auth/codex/ ./sdk/auth/ ./internal/api/handlers/management/ -run DevyreEarlierFiles
go test ./internal/managementasset/ -run DevyrePanel
go test -tags devyre_nopanel ./internal/managementasset/ ./internal/api/ -run DevyrePanel
go test ./internal/config/ -run 'DevyreDeployTemplate|ExpiringFirst|TailnetAuth|DevyreSession'
go test ./internal/quotareading/
go test ./internal/routingfocus/
go test ./internal/tailnetauth/
go test ./internal/api/handlers/management/ -run 'UsageCache|QuotaObserver|RoutingQuota|RoutingFocus|ForgetRemovedFocus|ExpiringFirst|RoutingStrategy|TailnetAuth|GetAuthSession|AuthenticateManagementKey|DevyreRedirect|DevyreAuthFileRoutes'
go test ./internal/auth/claude/ ./internal/auth/codex/ -run Devyre
go test ./sdk/cliproxy/auth/ -run 'ExpiringFirst|Focus|DevyreSession|DevyreTransient|DevyreLimitRefusal|DevyreAnotherServes'
go test ./sdk/cliproxy/ -run 'ExpiringFirst|DevyreSession'
go test ./sdk/api/handlers/openai/ ./sdk/api/handlers/claude/ ./internal/runtime/executor/ -run Devyre
go test ./internal/translator/openai/openai/responses/ -run Devyre
go test ./internal/codexaccountmodels/
go test ./internal/registry/ -run 'DevyreCatalogRetry|DevyreRefreshLoop'
go test ./internal/client/codex/models/ -run AccountModels
go test ./sdk/api/handlers/ -run 'UnknownModelIsTyped|AsksTheCodexAccounts'
go test ./sdk/api/handlers/openai/ -run UnroutableModel
go test ./sdk/cliproxy/ -run 'DevyreCodexModels|DevyreWithAccountCodexModels|CodexAddsTheAccountsOwnModels|CodexFreePlanServes'
go test ./internal/claudeaccountmodels/
go test ./sdk/cliproxy/ -run 'DevyreClaudeModels|DevyreAsksAnthropicForModels|DevyreWithAccountClaudeModels|ClaudeAddsTheAccountsOwnModels'
go test ./internal/antigravityaccountmodels/
go test ./internal/thinking/ -run DevyreRequestedLevel
go test ./sdk/api/handlers/ ./sdk/api/handlers/gemini/ -run 'AsksTheAntigravityAccounts'
go test ./sdk/cliproxy/ -run 'DevyreAntigravityModels|DevyreAsksGoogleForModels|DevyreFetchAntigravityAvailableModels|Antigravity'
go test ./test/ -run Devyre
```

The scripts must stay ASCII and parse in Windows PowerShell 5.1; this prints nothing when they do:

```powershell
Get-ChildItem devyre -Recurse -Filter *.ps1 | ForEach-Object { $e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile($_.FullName, [ref]$null, [ref]$e); if ($e) { "$($_.Name): $($e[0].Message)" } }
```

## Safety

- Personal use only. Never share client keys, serve other people, or expose CPA publicly: Tailscale Funnel stays off and every port binds to 127.0.0.1. `exposure-check.ps1` verifies both.
- Allow only your personal devices in `management.tailnet-auth`, never a CI runner, bot or shared machine, and tag the automation hosts so they are never candidates.
- Keep session affinity on, so threads don't hop between accounts.
- Never commit secrets, auth files, `config.yaml`, `.env`, real emails, tailnet IPs, logins or the tailnet hostname.

## Credits

- [router-for-me/CLIProxyAPI](https://github.com/router-for-me/CLIProxyAPI) (MIT): the upstream server. This fork keeps its license.
- [router-for-me/Cli-Proxy-API-Management-Center](https://github.com/router-for-me/Cli-Proxy-API-Management-Center) (MIT): the upstream management panel.
- [chhoumann/Cli-Proxy-API-Management-Center](https://github.com/chhoumann/Cli-Proxy-API-Management-Center) (MIT): the quota ledger (PR #2 and PR #3) that the panel fork merges.
- [bandoyer/CLIProxyAPI](https://github.com/bandoyer/CLIProxyAPI) issues #2 to #18: the research and decision log behind expiring-first routing, quota signals, poll intervals and client wiring.
- [pingdotgg/t3code](https://github.com/pingdotgg/t3code): the CLIProxyAPI hub client that `TestT3Hub_*` pins.
