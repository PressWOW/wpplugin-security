# Architecture

PressWOW Security & Privacy is a standalone single-site WordPress plugin (`PWSEC_*` constants, `PressWOW\Security` namespace, `pwsec` prefix, `presswow-security` text domain) requiring WordPress 7.2+ and PHP 8.5+. It ships three optional features (`passkeys`, `maintenance-mode`, and `secret-preview-link`) with no dependency on another PressWOW plugin.

## Bootstrap, lifecycle, and composition

`presswow-security.php` registers the `pwmlang_option_paths` filter at file load (before `plugins_loaded` freezes the provider registry), checks single-site mode (`is_multisite()` fails closed with an admin notice or `wp_die()` on activation), verifies `vendor-prefixed/autoload.php`, and initializes `PressWOW\Security\Plugin`. Generated `src/Generated/Plugin_Kernel.php` and `src/Generated/Console_Update_Client.php` (`scripts/sync-plugin-kernel` / `scripts/audit-plugin-kernel`) keep Console updates independent of Composer dependencies.

`Plugin` is an idempotent singleton constructing `Admin\Feature_Manager`, `Admin\Feature_Settings`, `Admin\Feature_List_Page` (admin-only), and `Features\Feature_Loader`, registering the `presswow-security` Abilities API category directly on `wp_abilities_api_categories_init`, and attaching `rest_post_dispatch` centrally for `Cache-Control: no-store, private` and `Pragma: no-cache` on `/pwsec/v1/` routes. Because no `.mo` translation files ship, `Plugin::init()` does not call `load_plugin_textdomain()`. Feature construction remains shared because active features span login, frontend, REST, cron, and user-deletion hooks.

Plugin activation validates shell requirements (`mixed $network_wide` cast at the hook boundary) and flushes rewrite rules; deactivation fires `pwsec_plugin_deactivating` (cancelling pending passkey ceremonies while retaining credentials), unconditionally unschedules every plugin cron hook (`pwsec_daily_cleanup`, `pwsec_daily_cleanup_follow_up`, `pwsec_deleted_user_cleanup_retry`, `pwsec_passkey_daily_cleanup`, `pwsec_passkey_daily_cleanup_follow_up`, `pwsec_passkey_deleted_user_cleanup_retry`), and flushes rewrite rules. `uninstall.php` runs without plugin bootstrap, iterates paginated sites via `get_sites()` when Multisite is active to drop current and legacy `pwsec_*` tables, `pwsec_*` options, and cron schedules per site, and clears `_pwsec_recent_authentication` user meta and Multisite `pwsec_*` site meta.

## Feature shell and authoring conventions

`Admin\Feature_Manager` loads committed `generated/feature-registry.php` without scanning `features/` or decoding JSON at runtime (failing closed via `_doing_it_wrong()` if invalid), normalizes retired or duplicate active slugs in memory on construction without frontend option writes, and persists pruned active slugs plus autoloaded `pwsec_active_features` / `pwsec_active_features_autoload_version` via `migrate_autoload_policy()` on `admin_init`.

Feature authoring rules:

- Place each feature under `features/{slug}/` using a lowercase hyphenated directory and matching `slug` in `feature.json`, with `feature_class` under `PressWOW\Security\Features\{Name}`.
- Implement `Contracts\Feature_Interface` (`register_hooks()`) and optionally `Contracts\Admin_Feature_Interface` (`register_admin_hooks()`). Keep `Feature.php` as a thin composition root over focused services; feature deactivation removes active behavior without erasing durable data.
- Define feature settings in `features/{slug}/settings.json` rather than adding separate admin pages unless the schema cannot express the workflow. Supported field types are `text`, `textarea`, `number` (`min`, `max`, `step`), `email`, `url`, `time`, `boolean`, `checkbox`, `select`, `radio`, `tab`, and `message`.
- `Admin\Feature_Settings` renders the inline accordion under **Tools > Available Tools**, ignores unknown submitted fields and malformed schema rows, treats omitted booleans/checkboxes as empty, preserves unknown stored keys, forces `pwsec_feature_{slug}_settings` non-autoloaded, and memoizes snapshots per PressWOW Multi-Language current-language context (invalidating every context on write so translated nested writes never leak across languages).
- Use `pwsec_` for hooks, options, metadata, cron, and REST identifiers; `pwsec-{slug}` for handles; `pwsec-{slug}__*` BEM classes; and `presswow-security` for translatable text.
- Register new JS entries in `webpack.config.js` with `output.path` at the plugin root and `output.clean: false`, commit `.asset.php` metadata, add source paths to `lint:js` and `lint:css`, and add unshipped source directories to `extra_release_exclusions` in `bin/build-config.php`.
- After adding or moving classes under `src/` or `features/` or changing manifests, regenerate `generated/feature-registry.php` (`scripts/generate-metadata-registries`) and `vendor-prefixed/` (`composer scope`).

When `passkeys` is explicitly activated in `Feature_List_Page`, `Feature::validate_activation()` runs Passkeys' origin, runtime, and schema initialization checks once; on error, it immediately deactivates `passkeys` and redirects with `pwsec_passkeys_activation=failed` so Tools shows one inline notice without reloading Passkeys on later requests.

## Scoped dependencies

Composer resolves `web-auth/webauthn-lib` `5.3.18` and `symfony/polyfill-intl-idn` under PHP platform `8.5.0` into `vendor/`, which never loads in WordPress. `bin/scope-dependencies.sh` runs PHP-Scoper `0.18.20` (`PressWOW\Security\Vendor`) against a temporary project copying `src/` and `features/` to produce `vendor-prefixed/` with an authoritative classmap and sorted SHA-256 manifest, retains the pinned WebAuthn deprecation patch, and guards `symfony/polyfill-uuid/bootstrap85.php` constants with `!defined(...)`.

## Passkeys

### Trust boundaries and storage

WebAuthn relies solely on `home_url('/')`: normalized ASCII hostname (`symfony/polyfill-intl-idn`) as RP ID and exact scheme/host/non-default port as origin, requiring HTTPS except on literal loopback hosts, discoverable credentials, user verification, `none` attestation, and `ES256`/`RS256` without metadata allowlists. Request host and forwarding headers never alter WebAuthn policy.

Schema version 5 (autoloaded `pwsec_passkey_schema_version = 5`, verified on activation, schema upgrade, or admin `admin_init` via `SHOW TABLE STATUS LIKE` with `$wpdb->esc_like()` for InnoDB before recording) owns four tables:

| Table | Role |
| --- | --- |
| `{$wpdb->prefix}pwsec_passkey_users` | One random 64-byte WebAuthn user handle per WordPress user (`user_id` primary key). |
| `{$wpdb->prefix}pwsec_passkey_credentials` | Opaque credential ID, 32-byte SHA-256 lookup hash, serialized credential source, counter, backup eligibility/state, metadata, label, timestamps. |
| `{$wpdb->prefix}pwsec_passkey_ceremonies` | SHA-256 `token_hash` primary key, purpose, optional user, optional hashed session binding, serialized options, RP policy, context, expiry, consumption timestamp. |
| `{$wpdb->prefix}pwsec_passkey_rate_limits` | `bucket_key` primary key, integer attempt counter, window expiry timestamp. |

Upgrading from any schema version below `5` performs a clean reset: drops legacy and v4 passkey tables (including `pwsec_passkey_security_events`), clears `_pwsec_recent_authentication` user meta, removes old deleted-user retry options and legacy schedules, and installs the four v5 tables.

Passkeys avoids frontend database queries and eager WebAuthn/REST/profile construction when schema version `5` is already autoloaded: `Feature::__construct()` defers `__()` calls until `admin_notices` renders, `Profile_Page` hooks only on admin, and `Feature::register_rest_controllers()` composes `WebAuthn_Service` plus `REST\Auth_Controller` and `REST\Account_Controller` (sharing `REST\Rest_Helpers`) lazily on `rest_api_init` at priority `5`.

Authentication requires the credential ID and verified WebAuthn user handle to resolve to the same WordPress owner, applies `wp_authenticate_user`, and updates signature counters via a single compare-and-swap query carrying `counter_revision` directly from `Credential_Store::find_by_credential_id()` into `Credential_Store::update_after_assertion()` (protecting 0-counter synced passkeys while avoiding an extra `SELECT`; backup eligibility is immutable after enrollment). `Login_Session` establishes the WordPress auth cookie and `600s` recent-authentication proof without running password-form `authenticate` filters. Profile mutations match both numeric row ID and WordPress user ID, and `Profile_Page::format_date()` falls back to UTC formatting if `wp_date()` returns `false`.

### Ceremonies, rate limits, and lifecycle

- `Ceremony_Store` generates 32 random bytes per ceremony and atomically marks `consumed_at` on `token_hash` before `WebAuthn_Service` checks purpose, user, session binding, expiry, or WebAuthn payloads.
- Anonymous login uses stateless JSON `{ token, options }` -> `{ token, response }` exchanges with no ceremony or hint cookies and enforces same-origin `Origin` headers when present. Authenticated profile ceremonies bind to a SHA-256 hash of the current WordPress session token. Recent-authentication proofs expire in `600s` and require a session token (application passwords cannot establish one).
- `Rate_Limiter` enforces network and site-wide quotas (`20` network / `300` site per `300s` for `auth_start`; `10` network / `150` site per `300s` for `auth_finish`, shared by login finish, registration, and recent authentication) using a single atomic `INSERT ... ON DUPLICATE KEY UPDATE` statement compatible with MySQL 8.0 and MariaDB, failing closed on DB errors. Network keys use HMAC-SHA-256 with WordPress auth salts.
- Daily cleanup (`pwsec_passkey_daily_cleanup`) drains expired ceremonies and rate limits in bounded 500-row batches (up to 10 batches per run) and schedules a 300-second follow-up event (`pwsec_passkey_daily_cleanup_follow_up`) when rows remain. User deletion removes that user's credentials, handle, ceremonies, and `_pwsec_recent_authentication` meta directly.

## Maintenance mode and secret preview link

- `maintenance-mode`: active only when both activated and `pwsec_maintenance_mode_enabled` is on. Blocks anonymous frontend (`template_redirect` priority `0`) and REST (`maintenance_mode`, yielding to earlier REST auth errors and exempting anonymous `/pwsec/v1/passkeys/authentication/start` and `/pwsec/v1/passkeys/authentication/finish` without setting a bypass cookie) with HTTP 503, no-cache headers, and bounded `Retry-After` (`60..86400`, default `1800`), and disables authenticated XML-RPC via `xmlrpc_enabled`. Bypass paths: logged-in user, presence-only configured bypass parameter (runtime `sanitize_key()`, reserving `p` and `access` to fall back to `bypass`), `pwsec_maintenance_mode_should_bypass`, or `pwsec_maintenance_bypass=1` session cookie. Multilingual message resolution checks PressWOW Multi-Language first, Polylang second only when Multi-Language is absent, and raw schema values last.
- `secret-preview-link`: validates positive `p` (`> 0` before calling `get_post()`) and deterministic 12-char `access` (`substr( wp_hash( $post_id . '|' . $post->guid ), 0, 12 )` via `hash_equals()`) for any existing `WP_Post` regardless of post type, `show_ui`, or status. Overrides only the main `WP_Query` as singular `publish` in-memory (keeping password checks), emits `nocache_headers()` and `X-Robots-Tag: noindex, nofollow`, and suppresses canonical redirect (`redirect_canonical` accepts `mixed`). `Preview_Link` filters `pwsec_secret_preview_link_query_args` then reasserts `p` and `access`; Maintenance Mode appends its bypass parameter only when active and enabled, and runs before preview query override.

## Browser assets

`@wordpress/scripts` builds `features/secret-preview-link/build/editor/index`, `features/passkeys/build/login/index`, and `features/passkeys/build/profile/index` with `clean: false`. PHP reads `.asset.php` metadata, adds `defer`, and localizes config before handles. Admin CSS (`assets/css/feature-list.css`, `features/passkeys/src/css/profile.css`) declares `wp-theme` and consumes WordPress 7.2 `--wp-admin-theme-color*` and `--wpds-*` tokens with fallbacks.

- Passkeys login (`features/passkeys/build/login/index`): loads on standard `wp-login.php` login/reauth/interim actions, reveals `[data-pwsec-passkey-login]` for WebAuthn browsers, starts `mediation: 'required'` only when the visitor clicks **Sign in with passkey** (no automatic prompt), serializes WebAuthn binary buffers directly without relying on native `toJSON()` (preventing extension proxy errors), sends `remember: true`, bypasses Cloudflare Rocket Loader, completes interim logins via `interim-login-success` without re-enqueueing the script, validates redirects server- and client-side, stays quiet when the user cancels (`AbortError`/`NotAllowedError`), and shows an inline error message on real failure while keeping password login usable.
- Passkeys profile (`features/passkeys/build/profile/index`): renders `owner_read_only`, `owner_editable`, or `administrator_delete` modes (reloading on confirmation success rather than unlocking controls in place), serializes credentials directly via shared `webauthn.js`, and updates status via DOM text properties.
- Secret preview link (`features/secret-preview-link/build/editor/index`): schedules block-editor toolbar updates via `requestAnimationFrame` with unmount cleanup, and registers the `presswow-security-secret-preview-link-entity-actions` ES module (`features/secret-preview-link/assets/js/entity-actions.js`) on `init`.
