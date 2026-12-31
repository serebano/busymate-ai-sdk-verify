# Changelog

## Unreleased

- License: the SDK is now MIT. Adds a `LICENSE` file; packages carry it from the next release. No SDK code or wire change.

## 0.2.2

- **Security: the in-memory replay cache fails closed when full (ECO-02 follow-up).** The TypeScript `MemoryReplayCache` evicted its oldest entry when full, even one still inside its `exp + 10` s window, so flooding it with valid tokens let a replay through. It now refuses the new token with the new reason `replay_cache_capacity` instead; expired entries are still swept. Python (`MemoryReplayCache(max_entries=50_000)`), PHP (`MAX_SEEN`, option `max_seen`) and Go (`MemoryReplay{Max}`, optional `ReplayCacheErr`) had no cap (unbounded); they now have the same 50,000-entry cap with the same fail-closed rule. Tests in all four languages.

## 0.2.1

- **Security: replay window closed (ECO-02).** The verifier accepts a token until `exp + 10` s (clock skew), but the replay cache forgot its `jti` at the raw `exp`, so the same token could be replayed in those last 10 seconds. Every verifier now hands the replay cache `exp + 10` (the same skew constant the expiry check uses): TypeScript (`ReplayCache.add(jti, exp + SKEW, now)`), Python, PHP and Go. A custom cache (Redis `SET NX EX`) that derives its TTL from the `exp` argument is covered without changes. New tests in each language: a replay at `exp + 5` s is refused. `docs/token-v3.md` step 17 says `exp + 10`. `@busymate/identity-check` has no code change; the version moves with the release.
- CI and release run on our own k3s runner (`ci-sdk-verify`), never GitHub-hosted (owner order 2026-11-04). npm trusted publishing and provenance need a GitHub-hosted runner, so `release.yml` publishes with the `NPM_TOKEN` secret again, without provenance. PHP checks use static-php.dev CLI builds 8.1.34 / 8.3.32. No package change.

## 0.2.0

- Account context (identity contract `host_account` / `host_env` / `host_user`, busymate-ai-src#3342/#3353): `verifyBusymateActor` returns `hostAccount`, `hostEnv` (`live` | `sandbox`) and `hostUser` when the token carries them, and omits them when it does not. A malformed value is refused with the new reason `bad_host_context`, before replay, so the `jti` stays usable. The rule is the whole value against `^[A-Za-z0-9:_-]{1,120}$`, or the `host_env` enum.
- `requireHostContext(actor)` throws `host_context_required` when `hostAccount` or `hostEnv` is missing.
- Python (`fullmatch`), PHP (`\A…\z` with `D`) and Go (`\A…\z`) verifiers do the same: `host_account` / `host_env` / `host_user` fields, `require_host_context` / `requireHostContext` / `RequireHostContext`. A trailing newline is refused in every language (vector `bad_host_account_trailing_newline`).
- Vectors: 48 cases (11 new host-context cases, including "a bad host claim burns no jti"). `@busymate/identity-check` 0.2.0 has no code change; the version moves with the release.

## 0.1.2

- Release through npm trusted publishing (GitHub OIDC) only; `release.yml` no longer reads an `NPM_TOKEN` secret. No code change from 0.1.1.

## 0.1.1

- First npm publish of `@busymate/ai-verify` and `@busymate/identity-check`, with provenance (`release.yml` uses GitHub OIDC, `--provenance --access public`). No code change from 0.1.0.

## 0.1.0

First release.

- `@busymate/ai-verify` 0.1.0: `verifyBusymateActor(req | headers | token, { audience, tenantId, connectorId, idp?, tool?, jwksUrl?, replayCache? })` returns `{ sub, idp, confirmed, tool, jti, supportSessionId }`. ES256 only, `typ bmai-actor+jwt`, exact `aud`, `tenant_id`, `connector_id`, optional `idp`, `actor_kind identified`, `exp - iat <= 120`, 10 s skew, `jti` replay (pluggable cache, in-memory default), optional `tool` match. Cached JWKS with refetch on unknown `kid`. Typed `BusymateActorError` with stable reason codes. `requireConfirmed()`. ESM + types, Node >= 18 and Deno, one dependency (`jose`).
- Python, PHP and Go single-file verifiers with the same check order and reason codes.
- Shared test vectors (`vectors/actor-v3.json`, 37 cases: valid and every rejection), run in CI by all five languages. Local set until the identity contract vectors are vendored (`scripts/sync-vectors.mjs`).
- `@busymate/identity-check` 0.1.0: JWKS, mint (signed out, optional signed in with a test session), `login_url` `bmai_prompt=none`, framing headers, `SameSite=None` cookies, actor round trip; human and `--json` output; zero dependencies.
- CI (`sdk-check`), a `release.yml` that attaches tarballs to the GitHub release and publishes to npm only when `NPM_TOKEN` exists.
