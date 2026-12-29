# Testing

PressWOW Security & Privacy implements the shared PressWOW testing contract (`composer qa`, `composer test:unit`, `composer test:integration`, `composer test:multilingual`, `composer test`, `composer release:gate`, `composer coverage:php`, `pnpm run build`, `pnpm run lint`, `pnpm run test`, `pnpm run test:js`, `pnpm run test:e2e`, `pnpm run audit:prod`, and `pnpm run audit:dev`).

## Local environment and product setup

- Pure PHP unit tests live in `qa/phpunittests` (`composer test:unit`). WordPress integration tests live in `tests/phpunit` (`composer test:integration`), multilingual provider tests in `tests/multilingual/` with `tests/bootstrap-multilingual.php` and `phpunit-multilingual.xml.dist` (`composer test:multilingual`), Jest tests in `tests/js`, and Playwright specs in `tests/e2e`.
- Development wp-env (`.wp-env.json`) uses port `8988`; test wp-env (`.wp-env.test.json`) uses port `8989` and maps `./tests/e2e/mu-plugins` (`pwsec-test-helper.php`, `manage_options` + `wp_rest` nonce gated, providing fast `POST /pwsec-test/v1/reset`, `/ensure-user`, and `/fixture-page` endpoints alongside `pwsec-e2e/v1/*` inspection/mutation helpers).
- Serialize Docker-backed commands from the workspace root with `scripts/with-wp-env-lock` (or `pnpm run wp-env:test:stop` if port `8989` remains occupied).

## Plugin-specific checks and intentional differences

- Scoped dependencies and QA: `composer scope` builds `vendor-prefixed/`, `composer scope:check` (included in `composer qa`) verifies zero drift, and `composer scope:test-safety` (included in `composer release:gate`) verifies interrupted replacement and lock contention safety. PHPStan level 6 (`treatPhpDocTypesAsCertain: false`) and PHPCS (`WordPress-Core`, `WordPress-Extra`, `WordPress.WP.I18n` for `presswow-security`) cover `presswow-security.php`, `uninstall.php`, `src/`, and `features/`, using `qa/phpstan-stubs/scoped-idn.stub` and `qa/phpstan-stubs/plugin-constants.stub` alongside `vendor-prefixed`.
- Boot, structure, and uninstall checks: `Plugin_Boot_Smoke_Test`, `Generated_Registry_Test`, `ScopedDependenciesTest`, `FoundationIntegrationTest`, `CredentialTest`, `RateLimiterTest`, `RecentAuthTest`, `RelyingPartyPolicyTest`, `WebAuthnPayloadTest`, `UninstallTest`, and `UninstallIntegrationTest` verify early `pwmlang_option_paths` registration, Multisite fail-closed boot/activation, `WP_UNINSTALL_PLUGIN` guard, shared vs admin service partitioning without eager `load_plugin_textdomain()`, feature activation/deactivation CSRF/capability gates, central `/pwsec/v1/` `no-store` REST headers, cron unscheduling on deactivation, single-site and paginated Multisite `uninstall.php` cleanup, clean-process scoped dependency isolation, SHA-256 manifest parity, and absence of Plugin Update Checker and Parsedown. Generated `src/Generated/Plugin_Kernel.php` and `src/Generated/Console_Update_Client.php` behavior is verified centrally by root `scripts/tests/plugin-kernel-test.php` and `scripts/audit-plugin-kernel`.
- Generated registry: `composer registry:check` verifies `features/*/feature.json` against `generated/feature-registry.php`.
- Database, Abilities, and WebAuthn tests: `SchemaAndCleanupIntegrationTest` verifies single-query InnoDB table validation, autoloaded v5 schema version, zero frontend Passkeys DB queries, lazy `rest_api_init` controller composition, bounded daily cleanup draining with follow-up cron scheduling, deactivation ceremony cancellation, and deleted-user removal; `WebAuthnCeremonyIntegrationTest` verifies ES256 registration and assertion, L2/L3 extensions, 0-counter `counter_revision` compare-and-swap, counter regression, and `wp_authenticate_user`; `LoginIntegrationTest` and `ProfileRestIntegrationTest` cover stateless JSON login ceremonies, atomic rate limiting, `authenticate` filter isolation, CSRF nonces, cross-session ceremony isolation, cross-user credential IDOR protection, profile modes, label XSS escaping, `wp_date()` false fallback, and sessionless application-password boundaries; `MaintenanceModeIntegrationTest` covers 503 message escaping, REST blocking, Passkeys auth route exemption without bypass cookie, and spoofed query protection; `SecretPreviewLinkIntegrationTest` covers `nocache_headers()`, `X-Robots-Tag: noindex, nofollow`, `$post_id = 0` guards, non-array query-arg filter safety, and widened `redirect_canonical`; `AbilitiesAndEntityActionsIntegrationTest` covers WordPress 7.2 Abilities (including per-post IDOR and missing-post existence-oracle parity) and DataViews entity actions.
- Frontend, E2E, and localization: `pnpm run lint` runs ESLint (`--max-warnings=0`) and stylelint across Passkeys and Secret Preview Link JS/CSS, `assets/css/**/*.css`, `tests/js`, `tests/e2e`, `webpack.config.js`, `playwright.config.js`, and `jest.config.js`. Playwright uses Chromium CDP virtual WebAuthn authenticators and enforces shared `pageerror`, `requestfailed`, and failed plugin-asset guards (`tests/e2e/helpers/runtime-guards.js`) across all specs without `mode: 'serial'`. All pnpm dependencies live in `devDependencies` (managed with `pnpm@12.30.1`). Regenerate `languages/presswow-security.pot` across `presswow-security.php`, `src/`, and shipped feature PHP/JS when copy changes, and validate with `msgfmt --check`.
- Release archive smoke test: `pnpm run test:e2e:artifact` builds a clean ZIP in a disposable clone and exercises it on port `8999` (`PWSEC_ARTIFACT_PORT` overrides) co-installed beside PressWOW Questionnaire to detect Composer symbol collisions, checking `plugins_api` changelog resolution and end-to-end passkey enrollment and click-to-start login.

## Multilingual provider matrix

The plugin opts into the shared multilingual matrix contract via `tests/.presswow-multilanguage-consumer` and generated runners `bin/run-multilingual-provider-matrix.sh` and `bin/run-multilingual-wp-env-adapter.sh`.

- `composer test:multilingual:presswow-multilanguage` (invoked by `composer test:multilingual`) provisions PressWOW Multi-Language alone (resolved via `PWMLANG_PLUGIN_PATH` or `../multilanguage` locally, and `PWMLANG_TEST_REF` + `PW_GITHUB_TOKEN` in CI), runs `tests/multilingual/MaintenanceModeMultilingualTest.php` via `phpunit-multilingual.xml.dist` and `tests/bootstrap-multilingual.php`, and destroys its temporary wp-env unless `KEEP_WP_ENV=1`.

## Multilingual Provider Feature Matrix

| Feature / scenario | Shared or provider-specific | PressWOW Multi-Language only |
| --- | --- | --- |
| Provider exclusivity assertion | Shared | Required |
| Maintenance message default-language fallback | Shared | Required |
| German message and nested English/restored context reads | Shared | Required |
| Localized REST maintenance response | Shared | Required |
| Translated message preserves the site-wide toggle, retry delay, and bypass parameter | Shared | Required |
| Integrated content mode remains option-based | Provider-specific (PressWOW Multi-Language) | Required |
