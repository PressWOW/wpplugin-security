# Testing

PressWOW Security & Privacy implements the shared PressWOW testing contract (`composer qa`, `composer test:unit`, `composer test:integration`, `composer test:multilingual`, `composer test`, `composer release:gate`, `composer coverage:php`, `npm run build`, `npm run lint`, `npm run test`, `npm run test:js`, `npm run test:e2e`, `npm run audit:prod`, and `npm run audit:dev`).

## Local environment and product setup

- Pure PHP unit tests live in `qa/phpunittests` (`composer test:unit`). WordPress integration tests live in `tests/phpunit`, multilingual provider tests in `tests/phpunit/multilingual/`, Jest tests in `tests/js`, and Playwright specs in `tests/e2e`.
- Development wp-env (`.wp-env.json`) uses port `8988`; test wp-env (`.wp-env.test.json`) uses port `8989` and maps `./tests/e2e/mu-plugins` (`pwsec-test-helper.php`, `manage_options` gated).
- Serialize Docker-backed commands from the workspace root with `scripts/with-wp-env-lock` (or `npm run wp-env:test:stop` if port `8989` remains occupied).

## Plugin-specific checks and intentional differences

- Scoped dependencies and QA: `composer scope` builds `vendor-prefixed/`, `composer scope:check` (included in `composer qa`) verifies zero drift, and `composer scope:test-safety` (included in `composer release:gate`) verifies interrupted replacement and lock contention safety. PHPStan level 6 (`treatPhpDocTypesAsCertain: false`) and PHPCS (`WordPress-Core`, `WordPress-Extra`, `WordPress.WP.I18n` for `presswow-security`) cover `presswow-security.php`, `uninstall.php`, `src/`, and `features/`, using `qa/phpstan-stubs/scoped-idn.stub` and `qa/phpstan-stubs/plugin-constants.stub` alongside `vendor-prefixed`.
- Structure, kernel, and uninstall checks: `Plugin_Structure_Test`, `ConsoleUpdateClientTest`, `ScopedDependenciesIntegrationTest`, `FoundationIntegrationTest`, `CredentialTest`, `UninstallTest`, and `UninstallIntegrationTest` verify feature discovery and activation loading, in-memory normalization vs `migrate_autoload_policy()` persistence (including autoloaded `pwsec_active_features_autoload_version`), idempotent `Plugin::init()` without eager `load_plugin_textdomain()`, central `/pwsec/v1/` `no-store` REST headers, shared vs admin audience partitioning (skipping updater filters on frontend and registering on dashboard), unconditional cron unscheduling on deactivation, Multisite paginated `uninstall.php` cleanup, subprocess bootstrap probes for `src/Generated/Plugin_Kernel.php` and `src/Generated/Console_Update_Client.php`, fail-safe missing-client handling, and absence of Plugin Update Checker and Parsedown (`ConsoleUpdateClientTest` runs in its own PHP process outside the WordPress `phpunit.xml.dist` suite). `scripts/audit-plugin-kernel` checks workspace drift.
- Generated registry: `composer registry:check` verifies `features/*/feature.json` against `generated/feature-registry.php`.
- Database, Abilities, and WebAuthn tests: `SchemaAndCleanupIntegrationTest` verifies autoloaded v5 table creation, `esc_like()` table validation, zero frontend Passkeys DB queries, lazy `rest_api_init` controller composition, clean legacy resets, bounded daily cleanup draining with follow-up cron scheduling, deactivation ceremony cancellation, and deleted-user removal; `WebAuthnCeremonyIntegrationTest` verifies ES256 registration and assertion, L2/L3 extensions, 0-counter `counter_revision` compare-and-swap, counter regression, and `wp_authenticate_user`; `LoginIntegrationTest` and `ProfileRestIntegrationTest` cover stateless JSON login ceremonies, atomic rate limiting, `authenticate` filter isolation, profile modes, `wp_date()` false fallback, and core REST authentication; `MaintenanceModeIntegrationTest` covers REST blocking, Passkeys auth route exemption without bypass cookie, and spoofed query protection; `SecretPreviewLinkIntegrationTest` covers `nocache_headers()`, `X-Robots-Tag: noindex, nofollow`, `$post_id = 0` guards, and widened `redirect_canonical`; `AbilitiesAndEntityActionsIntegrationTest` covers WordPress 7.2 Abilities and DataViews entity actions; Playwright uses Chromium CDP virtual WebAuthn authenticators.
- Frontend and localization: `npm run lint` runs ESLint (`--max-warnings=0`) and stylelint across Passkeys and Secret Preview Link JS/CSS, `assets/css/**/*.css`, `tests/js`, `tests/e2e`, `webpack.config.js`, `playwright.config.js`, and `jest.config.js` (which ignores `<rootDir>/.wp-env-home/` and `<rootDir>/.worktrees/`). All npm dependencies are in `devDependencies`. Regenerate `languages/presswow-security.pot` across `presswow-security.php`, `src/`, and shipped feature PHP/JS when copy changes, and validate with `msgfmt --check`.
- Release archive smoke test: `npm run test:e2e:artifact` builds a clean ZIP in a disposable clone and exercises it on port `8999` (`PWSEC_ARTIFACT_PORT` overrides) co-installed beside PressWOW Questionnaire to detect Composer symbol collisions, checking `plugins_api` changelog resolution and end-to-end passkey enrollment and click-to-start login.

## Multilingual provider matrix

The plugin opts into the shared multilingual matrix contract via `tests/.presswow-multilanguage-consumer` and generated runners `bin/run-multilingual-provider-matrix.sh` and `bin/run-multilingual-wp-env-adapter.sh`.

- `composer test:multilingual:polylang` provisions WordPress.org stable Polylang alone; `composer test:multilingual:presswow-multilanguage` provisions PressWOW Multi-Language alone (resolved via `PWMLANG_PLUGIN_PATH` or `../multilanguage` locally, and `PWMLANG_TEST_REF` + `PW_GITHUB_TOKEN` in CI). Both run `tests/phpunit/multilingual/MaintenanceModeProviderBehaviorTest.php` and destroy their temporary wp-env unless `KEEP_WP_ENV=1`.
- `FoundationIntegrationTest` and `MaintenanceModeMultilanguageBehaviorTest` cover context-partitioned repository memoization, non-autoloaded feature settings, and Polylang vs PressWOW Multi-Language precedence.

## Multilingual Provider Feature Matrix

| Feature / scenario | Shared or provider-specific | Polylang only | PressWOW Multi-Language only |
| --- | --- | --- | --- |
| Provider exclusivity assertion | Shared | Required | Required |
| Maintenance message default-language fallback | Shared | Required | Required |
| German message and nested English/restored context reads | Shared | Required | Required |
| Localized REST maintenance response | Shared | Required | Required |
| Translated message preserves the site-wide toggle, retry delay, and bypass parameter | Shared | Required | Required |
| Integrated content mode remains option-based | Provider-specific (PressWOW Multi-Language) | Not applicable | Required |
