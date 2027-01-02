---
# docs-prior-knowledge: WordPress developer, server administrator, or agent familiar with PHP, REST API, WebAuthn concepts, and the WordPress Abilities API.
# docs-task: Integrate with PressWOW Security & Privacy programmatically and inspect its storage, rate-limiting, WebAuthn policy, and lifecycle contracts.
# docs-goal: Call Abilities and REST endpoints accurately, hook into actions and filters safely, configure optional PressWOW Console updates, and understand database, cron, and uninstall internals.
# docs-scope: WordPress Abilities API (presswow-security category, both abilities with schemas, capabilities, annotations, and error codes, plus curl examples with env-var auth placeholders); REST API (pwsec/v1 no-store headers, auth/nonce vs app passwords, payload limits, rate limits, Maintenance Mode Passkeys exemption, and all 11 routes); all 9 PHP actions and 5 filters plus core hook interactions; DataViews entity action; WP-CLI note (no custom commands); wp-config.php constants (PWSEC_* and optional PW_CONSOLE_USER / PW_CONSOLE_LICENSE); public identifiers, storage tables, cron cleanup, WebAuthn policy, scoped dependencies, and uninstall cleanup.
# docs-out-of-scope: Internal PHP class methods under src/ or features/*/src/, UI tutorials (link to Guides), or internal build and test tooling.
title: Developer reference
order: 20
seo:
  description: "Developer reference for PressWOW Security & Privacy: WordPress Abilities API, pwsec/v1 REST endpoints, PHP hooks and filters, wp-config.php constants, and storage internals."
---

PressWOW Security & Privacy exposes WordPress Abilities API endpoints, a `pwsec/v1` REST API namespace, PHP actions and filters, a WordPress DataViews entity action, `wp-config.php` constants, and documented storage contracts for single-site WordPress 7.2 installations running PHP 8.5 or later.

For WordPress Admin workflows and settings tables, see the [Features reference](./features/index.md).

## WordPress Abilities API

PressWOW Security & Privacy registers the `presswow-security` ability category on `wp_abilities_api_categories_init` with the label `PressWOW Security & Privacy` and description `Abilities exposed by active PressWOW Security & Privacy features.`.

Each ability registers on `wp_abilities_api_init` only while its feature is active. Both abilities set `public: true`, `show_in_rest: true`, and annotations `readonly: true`, `destructive: false`, and `idempotent: true`.

### `presswow-security/get-maintenance-status`

Returns the active Maintenance Mode configuration when the `maintenance-mode` feature is active.

- **Label:** `Get Maintenance Status`.
- **Description:** Returns whether Maintenance Mode is enabled along with notice text, `Retry-After` duration, and bypass parameter.
- **Required capabilities:** `manage_options`.
- **Input schema:** Empty object (`type: object`, `additionalProperties: false`, `properties: {}`).
- **Errors:** WordPress denies execution (HTTP `403` over REST) when the caller lacks `manage_options`, and returns HTTP `404` when `maintenance-mode` is inactive.

The following table describes the fields in the output object (`additionalProperties: false`).

| Property | Type | Description |
| --- | --- | --- |
| `enabled` | `boolean` | Whether **Enable Maintenance Mode** is turned on. |
| `message` | `string` | Plain-text notice shown to visitors (filtered for the active language when PressWOW Multi-Language is active). |
| `retry_after` | `integer` | Bounded `Retry-After` delay in seconds (`60` to `86400`). |
| `bypass_parameter` | `string` | Sanitized query parameter key used to bypass Maintenance Mode. |

Because this ability declares `readonly: true`, call it over the WordPress Abilities REST API with `GET`. The following command calls `presswow-security/get-maintenance-status` with Application Password credentials from environment variables. Replace `example.com` with your site domain.

```bash
curl -sS \
  -u "$WP_USER:$WP_APP_PASSWORD" \
  "https://example.com/wp-json/wp-abilities/v1/abilities/presswow-security/get-maintenance-status/run"
```

### `presswow-security/get-preview-link`

Generates a signed secret preview URL for an editable post or page when the `secret-preview-link` feature is active.

- **Label:** `Get Preview Link`.
- **Description:** Generates a signed tokenized secret preview URL for an editable post or page.
- **Required capabilities:** Global `edit_posts` and per-post `edit_post` for the requested `post_id`.
- **Errors:** Returns `WP_Error` with code `pwsec_preview_link_not_found` (HTTP `404`) when the post does not exist. WordPress denies execution (HTTP `403` over REST) when the caller lacks `edit_posts` or `edit_post` for that post.

This table lists the required input property (`additionalProperties: false`).

| Property | Type | Required | Constraints | Description |
| --- | --- | --- | --- | --- |
| `post_id` | `integer` | Yes | Minimum `1` | WordPress post ID to preview. |

Each successful call returns an object (`additionalProperties: false`) with two properties.

| Property | Type | Description |
| --- | --- | --- |
| `post_id` | `integer` | Resolved WordPress post ID. |
| `url` | `string` | Full secret preview URL containing `p`, `access`, and any query arguments added through `pwsec_secret_preview_link_query_args`. |

Run this command to invoke `presswow-security/get-preview-link` over the WordPress Abilities REST API with `GET`. Replace `example.com` with your site domain and `42` with an editable post ID.

```bash
curl -sS -G \
  -u "$WP_USER:$WP_APP_PASSWORD" \
  --data-urlencode "input[post_id]=42" \
  "https://example.com/wp-json/wp-abilities/v1/abilities/presswow-security/get-preview-link/run"
```

## REST API endpoints

PressWOW Security & Privacy exposes 11 endpoints under the `pwsec/v1` namespace. Each feature registers its routes only while that feature is active.

### Caching, authentication, and Maintenance Mode behavior

Every response under `/pwsec/v1` centrally sets `Cache-Control: no-store, private` and `Pragma: no-cache`, even when `passkeys` is inactive.

Cookie-authenticated requests must include a valid `X-WP-Nonce` header generated with `wp_create_nonce( 'wp_rest' )`. WordPress Application Passwords authenticate through WordPress Core without a nonce, so they can call `GET /wp-json/pwsec/v1/preview-link/{id}`, `GET /wp-json/pwsec/v1/passkeys/credentials/{user_id}`, and administrator passkey deletion for another user. Because Application Password requests have no browser session token, they cannot create or satisfy a session-bound recent-authentication proof (`600` seconds lifetime) and cannot enroll, rename, or self-delete passkeys.

When Maintenance Mode is active and enabled, anonymous REST requests to other endpoints receive HTTP `503` with error code `maintenance_mode`, the configured message, `Retry-After`, `Cache-Control: no-store, no-cache, must-revalidate, max-age=0`, and `Pragma: no-cache` (without overriding earlier REST authentication errors). `POST /wp-json/pwsec/v1/passkeys/authentication/start` and `POST /wp-json/pwsec/v1/passkeys/authentication/finish` are exempt from the Maintenance Mode `503` block without setting a bypass cookie.

### Payload limits

Passkeys REST endpoints validate request body size, JSON nesting depth, and field length before deserialization. The following table lists the enforced bounds.

| Input | Limit | Scope |
| --- | --- | --- |
| Start, rename, delete, and password-confirmation JSON body | `4,096` bytes (depth `16`) | All non-finish `POST` Passkeys routes. |
| WebAuthn finish JSON body | `65,536` bytes (depth `32`) | All three `.../finish` Passkeys routes. |
| Scalar string values and object keys in finish payloads | `4,096` bytes | Every string value except `response.attestationObject` (`65,536` bytes). |
| Redirect target (`redirect`) | `2,048` bytes | `POST /wp-json/pwsec/v1/passkeys/authentication/start`. |
| Ceremony token (`token`) | `128` ASCII characters | Matches `/^[A-Za-z0-9_-]+$/`. |
| Passkey label (`label`) | `100` multibyte characters | Measured after `sanitize_text_field()`. |
| Confirmation password (`password`) | `4,096` bytes (non-empty) | `POST /wp-json/pwsec/v1/passkeys/recent-authentication/password`. |

### Rate limits

Passkeys rate-limits public login and authenticated ceremony endpoints atomically in the database over a `300`-second window. Each request checks a per-network bucket first (keyed by an HMAC-SHA-256 hash of the client IP address using `wp_salt( 'auth' )`) and then a site-wide bucket.

The following table lists the rate-limit buckets and quotas.

| Bucket | Network limit | Site-wide limit | Window | Routes covered |
| --- | --- | --- | --- | --- |
| `auth_start` | `20` requests | `300` requests | `300` seconds | `POST /wp-json/pwsec/v1/passkeys/authentication/start` |
| `auth_finish` | `10` requests | `150` requests | `300` seconds | `POST /wp-json/pwsec/v1/passkeys/authentication/finish`, `registration/start`, `registration/finish`, `recent-authentication/password`, `recent-authentication/passkey/start`, `recent-authentication/passkey/finish` |

Listing, renaming, and deleting credentials do not consume the `auth_finish` bucket.

When a request exceeds a quota, the endpoint returns HTTP `429` with a `Retry-After` header (seconds until the current window expires) and JSON body `{"code":"pwsec_rate_limited","message":"The passkey request could not be completed."}`. Database errors during rate-limit checks fail closed with HTTP `429` and `Retry-After: 300`.

### Secret Preview Link endpoint

When `secret-preview-link` is active, it exposes one authenticated read endpoint for generating preview URLs.

#### `GET /wp-json/pwsec/v1/preview-link/{id}`

Returns the signed secret preview URL for a single post.

- **Authentication and capabilities:** Requires `edit_posts` and per-post `edit_post` for `{id}` (`integer`, minimum `1`).
- **Response (`200`):** `{"url": "https://example.com/?p=42&access=<preview-token>"}`. When Maintenance Mode is active and enabled, the URL also includes its bypass query parameter.
- **Error codes:** `403` (`pwsec_preview_link_forbidden`), `404` (`pwsec_preview_link_not_found`).

The following command fetches a preview link with Application Password credentials from environment variables. Replace `example.com` with your site domain and `42` with an editable post ID.

```bash
curl -sS \
  -u "$WP_USER:$WP_APP_PASSWORD" \
  "https://example.com/wp-json/pwsec/v1/preview-link/42"
```

### Passkeys login endpoints

Both login endpoints are public, exempt from Maintenance Mode `503` blocking, and validate the `Origin` request header against the site’s WebAuthn origin whenever an `Origin` header is present.

#### `POST /wp-json/pwsec/v1/passkeys/authentication/start`

Starts a discoverable (usernameless) passkey login ceremony without setting cookies.

- **Authentication and limits:** Public; consumes `auth_start`.
- **Request body:** Optional JSON object with `remember` (`boolean`, default `true`) and `redirect` (`string`, default `""`, max `2,048` bytes). Unknown keys fail validation.
- **Response (`200`):** `{"token": "<ceremony-token>", "options": { ... }}`, where `options` is a serialized WebAuthn `PublicKeyCredentialRequestOptions` object with an empty `allowCredentials` array.
- **Error codes:** `400` (`pwsec_authentication_failed`), `429` (`pwsec_rate_limited`).

#### `POST /wp-json/pwsec/v1/passkeys/authentication/finish`

Verifies a WebAuthn assertion, signs the WordPress account in, and establishes a `600`-second recent-authentication proof for the new session.

- **Authentication and limits:** Public; consumes `auth_finish`.
- **Request body:** JSON object `{"token": "<ceremony-token>", "response": { ... }}` containing the ceremony token and serialized WebAuthn `PublicKeyCredential` assertion response. Unknown top-level keys fail validation.
- **Behavior:** Consumes the ceremony atomically before verifying the assertion, runs `wp_authenticate_user`, sets the WordPress auth cookie (persistent when `remember` was `true`), fires `wp_login` and `pwsec_passkey_authenticated`, and validates the stored redirect target with `wp_validate_redirect()` (falling back to `admin_url()`).
- **Response (`200`):** `{"redirect": "https://example.com/wp-admin/"}`.
- **Error codes:** `400` (`pwsec_authentication_failed`), `429` (`pwsec_rate_limited`).

### Passkeys enrollment and management endpoints

All eight account endpoints require an authenticated WordPress user. Cookie-authenticated requests must send `X-WP-Nonce`.

#### `POST /wp-json/pwsec/v1/passkeys/registration/start`

Starts a passkey registration ceremony for the current user. Self-service only.

- **Authentication and limits:** Current user with `edit_user` on self, valid session-bound recent-authentication proof, and `auth_finish` rate limit.
- **Request body:** Optional JSON object `{"label": "Work laptop"}` (`string`, max `100` multibyte characters after `sanitize_text_field()`). Unknown keys fail validation.
- **Response (`200`):** `{"token": "<ceremony-token>", "options": { ... }}`, where `options` is a serialized WebAuthn `PublicKeyCredentialCreationOptions` object.
- **Error codes:** `400` (`pwsec_request_failed`), `401` (`pwsec_not_authenticated`), `403` (`pwsec_forbidden`, `pwsec_recent_authentication_required`), `429` (`pwsec_rate_limited`).

#### `POST /wp-json/pwsec/v1/passkeys/registration/finish`

Verifies a WebAuthn attestation response and stores the new passkey for the current user.

- **Authentication and limits:** Same as `POST /wp-json/pwsec/v1/passkeys/registration/start`, plus a matching session-bound registration ceremony.
- **Request body:** JSON object `{"token": "<ceremony-token>", "response": { ... }}`.
- **Response (`201`):** `{"id": 12, "message": "Passkey added."}`. Fires `pwsec_passkey_registered`.
- **Error codes:** `400` (`pwsec_request_failed`), `401` (`pwsec_not_authenticated`), `403` (`pwsec_forbidden`, `pwsec_recent_authentication_required`), `429` (`pwsec_rate_limited`).

#### `GET /wp-json/pwsec/v1/passkeys/credentials/{user_id}`

Lists registered passkeys for `{user_id}` (`integer`, minimum `1`).

- **Authentication and limits:** Logged-in user with `edit_user` for `{user_id}`. Does not require recent authentication or consume a rate-limit bucket.
- **Request body:** Empty.
- **Response (`200`):** JSON object `{"credentials": [...]}` ordered by `id` ascending. Each item contains `id` (`integer`), `label` (`string`), `created_at` (ISO 8601 `DATE_ATOM` string), `last_used_at` (ISO 8601 `DATE_ATOM` string or `null`), and `authenticator` (`Device passkey`, `Security key or nearby device`, or `Passkey`).
- **Error codes:** `401` (`pwsec_not_authenticated`), `403` (`pwsec_forbidden`).

#### `POST /wp-json/pwsec/v1/passkeys/credentials/{user_id}/{credential_id}/rename`

Renames a passkey owned by the current user (`credential_id` is the numeric credential row ID, minimum `1`).

- **Authentication and limits:** Current user must match `{user_id}`, hold `edit_user` on self, and hold a valid recent-authentication proof. Does not consume `auth_finish`.
- **Request body:** JSON object `{"label": "New label"}` (`label` is required, max `100` multibyte characters after `sanitize_text_field()`).
- **Response (`200`):** `{"message": "Passkey renamed."}`. Fires `pwsec_passkey_renamed` only when the stored label changes.
- **Error codes:** `400` (`pwsec_request_failed`), `401` (`pwsec_not_authenticated`), `403` (`pwsec_forbidden`, `pwsec_recent_authentication_required`), `404` (`pwsec_credential_unavailable`).

#### `POST /wp-json/pwsec/v1/passkeys/credentials/{user_id}/{credential_id}/delete`

Deletes a registered passkey (`credential_id` is the numeric credential row ID, minimum `1`).

- **Authentication and limits:** Logged-in user with `edit_user` for `{user_id}`. Requires a valid recent-authentication proof when the caller deletes their own passkey; skips recent authentication when an administrator deletes another user’s passkey. Does not consume `auth_finish`.
- **Request body:** Empty object `{}` (or an empty body).
- **Response (`200`):** `{"message": "Passkey deleted."}`. Fires `pwsec_passkey_deleted`.
- **Error codes:** `400` (`pwsec_request_failed`), `401` (`pwsec_not_authenticated`), `403` (`pwsec_forbidden`, `pwsec_recent_authentication_required`), `404` (`pwsec_credential_unavailable`).

#### `POST /wp-json/pwsec/v1/passkeys/recent-authentication/password`

Verifies the current user’s WordPress password and stores a `600`-second recent-authentication proof bound to the current browser session.

- **Authentication and limits:** Current user with `edit_user` on self and an active WordPress session token; consumes `auth_finish`.
- **Request body:** JSON object `{"password": "<current-password>"}` (non-empty string, max `4,096` bytes).
- **Response (`200`):** `{"message": "Authentication confirmed."}`.
- **Error codes:** `400` (`pwsec_request_failed`), `401` (`pwsec_not_authenticated`), `403` (`pwsec_forbidden`, `pwsec_authentication_failed`), `429` (`pwsec_rate_limited`).

#### `POST /wp-json/pwsec/v1/passkeys/recent-authentication/passkey/start`

Starts a recent-authentication WebAuthn ceremony scoped to the current user’s registered passkeys.

- **Authentication and limits:** Current user with `edit_user` on self, an active WordPress session token, and at least one registered passkey; consumes `auth_finish`.
- **Request body:** Empty object `{}` (or an empty body).
- **Response (`200`):** `{"token": "<ceremony-token>", "options": { ... }}`, with `allowCredentials` populated from that account’s registered credentials.
- **Error codes:** `400` (`pwsec_request_failed`), `401` (`pwsec_not_authenticated`), `403` (`pwsec_forbidden`, `pwsec_authentication_failed`), `429` (`pwsec_rate_limited`).

#### `POST /wp-json/pwsec/v1/passkeys/recent-authentication/passkey/finish`

Verifies a recent-authentication WebAuthn assertion and stores a `600`-second recent-authentication proof bound to the current browser session.

- **Authentication and limits:** Same as `POST /wp-json/pwsec/v1/passkeys/recent-authentication/passkey/start`, plus a matching session-bound ceremony.
- **Request body:** JSON object `{"token": "<ceremony-token>", "response": { ... }}`.
- **Response (`200`):** `{"message": "Authentication confirmed."}`.
- **Error codes:** `400` (`pwsec_request_failed`), `401` (`pwsec_not_authenticated`), `403` (`pwsec_forbidden`, `pwsec_authentication_failed`), `429` (`pwsec_rate_limited`).

## PHP actions and filters

PressWOW Security & Privacy fires nine custom actions, applies five custom filters, and integrates with core WordPress and PressWOW Multi-Language hooks.

### Actions

The following table lists every `pwsec_*` action with its signature and timing.

| Action | Arguments | When it fires |
| --- | --- | --- |
| `pwsec_plugin_deactivating` | None | During plugin deactivation before rewrite rules flush. |
| `pwsec_feature_deactivated` | `string $slug` | Once for each feature slug removed from `pwsec_active_features` (fires for both WordPress Admin toggles and direct `update_option()` writes). |
| `pwsec_feature_activated_{$slug}` | None | When feature `{$slug}` (`maintenance-mode`, `passkeys`, or `secret-preview-link`) is activated through the plugin’s feature manager. |
| `pwsec_feature_deactivated_{$slug}` | None | When feature `{$slug}` is deactivated through the plugin’s feature manager. |
| `pwsec_passkey_registered` | `int $user_id, int $record_id` | After a new passkey credential is verified and saved. |
| `pwsec_passkey_renamed` | `int $user_id, int $record_id` | After a passkey label changes. Does not fire when the sanitized label matches the existing label. |
| `pwsec_passkey_deleted` | `int $user_id, int $record_id, int $actor_user_id` | After a passkey credential is deleted. `$actor_user_id` is the WordPress user ID that deleted the passkey. |
| `pwsec_passkey_authenticated` | `int $user_id, int $record_id` | After a passkey sign-in sets the WordPress auth cookie and fires `wp_login`. |
| `pwsec_passkey_counter_regression` | `int $user_id` | When an authenticator reports a signature counter that did not advance past a non-zero stored counter, before the assertion is rejected. |

This example logs passkey sign-ins and counter-regression alerts to your site’s PHP error log.

```php
add_action(
	'pwsec_passkey_authenticated',
	static function ( int $user_id, int $record_id ): void {
		error_log( sprintf( 'User %d signed in with passkey record %d.', $user_id, $record_id ) );
	},
	10,
	2
);

add_action(
	'pwsec_passkey_counter_regression',
	static function ( int $user_id ): void {
		error_log( sprintf( 'Possible cloned authenticator detected for user %d.', $user_id ) );
	}
);
```

### Filters

The following table summarizes all five `pwsec_*` filters, their parameters, and their return constraints.

| Filter | Signature | Default and return rules |
| --- | --- | --- |
| `pwsec_maintenance_mode_should_bypass` | `( bool $should_bypass ): bool` | Default `false`. Returning a truthy value bypasses Maintenance Mode for the request and sets the `pwsec_maintenance_bypass` session cookie. |
| `pwsec_secret_preview_link_query_args` | `( array $query_args, \WP_Post $post ): array` | Filters query arguments for generated secret preview URLs. The plugin ignores non-array returns and always reasserts the canonical `p` and `access` parameters afterward. |
| `pwsec_client_address` | `( string $default, array $server ): string` | Filters the client IP address used for Passkeys network rate-limit buckets. `$default` is the normalized `REMOTE_ADDR` IP or `'unavailable'`; `$server` is `$_SERVER`. Non-IP return values fall back to `$default`. |
| `pwsec_passkey_creation_timeout` | `( int $milliseconds ): int` | Filters the WebAuthn registration timeout in milliseconds. Default `120000`; integer returns are clamped to `60000`–`300000`, and non-integer returns fall back to `120000`. |
| `pwsec_passkey_request_timeout` | `( int $milliseconds ): int` | Filters the WebAuthn authentication and recent-authentication timeout in milliseconds. Default `120000`; integer returns are clamped to `60000`–`300000`, and non-integer returns fall back to `120000`. |

Use this filter to bypass Maintenance Mode for requests with a custom header from your monitoring probe. Replace `HTTP_X_HEALTH_CHECK` (PHP’s `$_SERVER` header naming format) and `expected-value` with your own header name and value.

```php
add_filter(
	'pwsec_maintenance_mode_should_bypass',
	static function ( bool $should_bypass ): bool {
		if ( $should_bypass ) {
			return true;
		}

		$header = $_SERVER['HTTP_X_HEALTH_CHECK'] ?? '';
		return is_string( $header ) && hash_equals( 'expected-value', $header );
	}
);
```

To attach a tracking parameter to generated secret preview links without altering the signed `p` and `access` parameters, hook `pwsec_secret_preview_link_query_args`:

```php
add_filter(
	'pwsec_secret_preview_link_query_args',
	static function ( array $query_args, \WP_Post $post ): array {
		$query_args['review_type'] = $post->post_type;
		return $query_args;
	},
	10,
	2
);
```

When WordPress runs behind a trusted reverse proxy, filter `pwsec_client_address` so Passkeys rate-limits each visitor rather than the proxy. Replace `203.0.113.10` with your proxy’s IP address.

```php
add_filter(
	'pwsec_client_address',
	static function ( string $default, array $server ): string {
		$trusted_proxies = array( '203.0.113.10' );
		if ( ! in_array( $default, $trusted_proxies, true ) ) {
			return $default;
		}

		$forwarded = $server['HTTP_X_FORWARDED_FOR'] ?? '';
		if ( ! is_string( $forwarded ) || '' === $forwarded ) {
			return $default;
		}

		$client_ip = trim( explode( ',', $forwarded )[0] );
		return false !== filter_var( $client_ip, FILTER_VALIDATE_IP ) ? $client_ip : $default;
	},
	10,
	2
);
```

To shorten both WebAuthn ceremony timeouts to `90` seconds (`90000` milliseconds), return `90000` from both timeout filters:

```php
add_filter( 'pwsec_passkey_creation_timeout', static fn(): int => 90000 );
add_filter( 'pwsec_passkey_request_timeout', static fn(): int => 90000 );
```

### Core WordPress and PressWOW Multi-Language hook interactions

PressWOW Security & Privacy integrates with three external hooks:

- `wp_authenticate_user`: Applied with `( $user, '' )` after verifying a passkey assertion so third-party security plugins can block locked or disabled accounts. Standard password-form `authenticate` filters do not run during passkey sign-in.
- `wp_login`: Fired with `( $user->user_login, $user )` after a verified passkey sign-in sets the WordPress authentication cookie and establishes the recent-authentication proof.
- `pwmlang_option_paths`: Filtered at plugin file load to register `pwsec_maintenance_mode_message` inside `pwsec_feature_maintenance_mode_settings` as a translatable `string` option for PressWOW Multi-Language.

## DataViews entity action

When `secret-preview-link` is active, PressWOW Security & Privacy registers a WordPress 7.2 DataViews entity action on `wp_entity_actions_api_init` backed by a JavaScript script module registered on `init`.

The following list summarizes its registration contract.

- **Action ID:** `pwsec-secret-preview-link`.
- **Origin:** `presswow-security`.
- **Label:** `Copy Secret Preview Link`.
- **Bulk support:** `supportsBulk: false`.
- **Script module handle:** `presswow-security-secret-preview-link-entity-actions`.
- **Registered post types:** Every post type with `show_in_rest => true` that passes `is_post_type_viewable()` and for which the current user holds that post type’s `edit_posts` capability.
- **Item eligibility:** Items with a truthy `id` and a `status` other than `trash` or `auto-draft`. Selecting the action calls `/pwsec/v1/preview-link/{id}` through `wp.apiFetch`, writes the URL to the clipboard (or opens it in a new tab if clipboard access is unavailable), and displays a snackbar notice.

## WP-CLI

PressWOW Security & Privacy does not register custom WP-CLI commands. You can inspect its stored options with standard WordPress core WP-CLI commands such as `wp option get pwsec_active_features`.

## `wp-config.php` constants

PressWOW Security & Privacy defines five read-only bootstrap constants and reads two optional PressWOW Console constants from `wp-config.php`.

### Plugin constants

The following table lists the constants defined when the plugin loads.

| Constant | Type | Value |
| --- | --- | --- |
| `PWSEC_VERSION` | `string` | Installed plugin version string. |
| `PWSEC_FILE` | `string` | Absolute path to the main plugin file. |
| `PWSEC_PATH` | `string` | Trailing-slashed directory path of the plugin. |
| `PWSEC_URL` | `string` | Trailing-slashed base URL of the plugin. |
| `PWSEC_BASENAME` | `string` | WordPress plugin basename (`presswow-security/presswow-security.php`). |

### Optional PressWOW Console constants

`PW_CONSOLE_USER` and `PW_CONSOLE_LICENSE` are optional and required only when you want automated updates from `https://console.presswow.com` (`Update URI: https://console.presswow.com/plugins/presswow-security`). The plugin functions without them.

The updater reads both constants at request time without storing credentials in the database, sends HTTP Basic Authentication over HTTPS with redirects disabled (`redirection => 0`), and verifies every downloaded package against the cached `sha256` digest before WordPress installs it.

The following example configures PressWOW Console updates in `wp-config.php`. Replace the placeholder strings with your PressWOW Console username and license key.

```php
define( 'PW_CONSOLE_USER', 'your-console-username' );
define( 'PW_CONSOLE_LICENSE', 'your-console-license-key' );
```

## Public identifiers, storage, and server internals

PressWOW Security & Privacy stores configuration in WordPress options, session proofs in user meta, a bypass flag in a browser-session cookie, and passkey state in four InnoDB tables.

### Options, user meta, and cookies

The following table lists every option, user meta key, and cookie that the plugin stores.

| Identifier | Storage | Format and behavior |
| --- | --- | --- |
| `pwsec_active_features` | WordPress option (autoloaded) | List of active feature slugs (`maintenance-mode`, `passkeys`, `secret-preview-link`). Unknown or duplicate slugs are ignored on read and pruned on write. |
| `pwsec_feature_maintenance_mode_settings` | WordPress option (non-autoloaded) | Associative array containing `pwsec_maintenance_mode_enabled` (`false`), `pwsec_maintenance_mode_message` (`We will be back shortly.`), `pwsec_maintenance_mode_retry_after` (`1800`, clamped `60`–`86400`), and `pwsec_maintenance_mode_bypass_parameter` (`bypass`; `sanitize_key()`, with empty, `p`, or `access` falling back to `bypass`). Saving settings preserves unknown keys. |
| `pwsec_passkey_schema_version` | WordPress option (autoloaded) | Installed Passkeys database schema version (`5`), created when `passkeys` verifies its InnoDB tables. |
| `_pwsec_recent_authentication` | WordPress user meta | Associative array mapping 64-character lowercase SHA-256 hashes of WordPress session tokens to UTC Unix timestamps. Entries expire after `600` seconds. |
| `pwsec_maintenance_bypass` | Browser cookie | Value `'1'`, browser-session lifetime (`expires: 0`), path `/`, `HttpOnly`, `SameSite=Lax`, and `Secure` when `is_ssl()` is true. |

### Passkeys database tables

When `passkeys` is active, it maintains four InnoDB tables (schema version `5`) and verifies their storage engine with `SHOW TABLE STATUS` before recording `pwsec_passkey_schema_version`.

The following table describes each Passkeys database table.

| Table | Purpose |
| --- | --- |
| `{$wpdb->prefix}pwsec_passkey_users` | Stores one random 64-byte binary WebAuthn `user_handle` for each WordPress `user_id` (`user_id` primary key, unique `user_handle`). |
| `{$wpdb->prefix}pwsec_passkey_credentials` | Stores each enrolled passkey: opaque `credential_id`, 32-byte SHA-256 `credential_id_hash` (unique), serialized `credential_source`, `signature_counter`, `counter_revision`, `transports`, `authenticator_attachment`, `backup_eligible`, `backup_state`, `aaguid`, `label` (max `100` chars), `created_at`, and `last_used_at`. |
| `{$wpdb->prefix}pwsec_passkey_ceremonies` | Stores single-use WebAuthn ceremonies keyed by 32-byte SHA-256 `token_hash`, with `purpose`, optional `user_id`, optional `session_hash`, `relying_party_id`, `origin`, serialized `options`, `context`, `created_at`, `expires_at`, and `consumed_at`. |
| `{$wpdb->prefix}pwsec_passkey_rate_limits` | Stores atomic rate-limit counters keyed by `bucket_key`, with `attempts` and `expires_at`. |

### Scheduled cleanup (WP-Cron)

While `passkeys` is active, the plugin schedules two WP-Cron hooks to remove expired ceremonies and rate-limit rows:

- `pwsec_passkey_daily_cleanup`: Daily recurring event that deletes expired rows from `pwsec_passkey_ceremonies` and `pwsec_passkey_rate_limits` in batches of `500` rows, up to `10` batches per run.
- `pwsec_passkey_daily_cleanup_follow_up`: Single event scheduled `300` seconds later whenever expired rows remain after `10` batches.

The plugin unschedules both cron hooks when you deactivate `passkeys` or the plugin, and during uninstall.

### WebAuthn relying-party policy and cryptographic verification

Passkeys derives its WebAuthn relying-party ID (RP ID) and allowed origin strictly from `home_url('/')`. Request `Host` headers and proxy forwarding headers never alter the WebAuthn policy. The following rules govern WebAuthn verification:

- **RP ID and origin:** The RP ID is the normalized ASCII hostname, converted with Internationalized Domain Names in Applications (IDNA) UTS46 for non-ASCII or punycode domains. The allowed origin is the exact scheme, host, and non-default port with no path. Passkeys requires HTTPS outside literal loopback hosts (`localhost`, `127.0.0.0/8`, and `::1`) and rejects subdomain origins, mapped domains, and cross-origin ceremonies (`crossOrigin` or `topOrigin`).
- **Algorithms and attestation:** Accepts `ES256` (`-7`) and `RS256` (`-257`) public keys only (rejecting any key containing private parameters), uses `none` attestation, and does not enforce authenticator metadata allowlists.
- **User verification and discoverability:** Requires discoverable credentials (`residentKey: required`) and `userVerification: required`.
- **Ceremony and proof lifetimes:** Ceremonies expire after `300` seconds and are consumed atomically (`consumed_at`) before verification. Session-bound recent-authentication proofs expire after `600` seconds.
- **Signature counter compare-and-swap:** Verified assertions update `signature_counter`, `counter_revision`, `backup_state`, and `last_used_at` in one conditional `UPDATE` matching the previous `signature_counter`, `counter_revision`, and immutable `backup_eligible` value. This conditional update preserves `0`-counter synced passkeys, rejects concurrent replays, and fires `pwsec_passkey_counter_regression` on non-zero counter regression.
- **Reverse-proxy environments:** When WordPress runs behind a reverse proxy or CDN, filter `pwsec_client_address` (see [Filters](#filters)) so Passkeys rate-limits each visitor’s IP address instead of the proxy’s IP address.

### Secret Preview Link token format

Secret preview links use a deterministic 12-character lowercase hexadecimal token derived from the post ID and `guid`:

```php
substr( wp_hash( $post_id . '|' . $post->guid ), 0, 12 )
```

The plugin verifies incoming requests with `hash_equals()`. Because the token depends on `wp_hash()`, rotating your WordPress security salts in `wp-config.php` invalidates all existing preview links.

### Scoped dependencies

Production PHP dependencies, including the WebAuthn, CBOR Object Signing and Encryption (COSE), and IDNA libraries, and Composer runtime classes are scoped under the `PressWOW\Security\Vendor` namespace to avoid class collisions with other WordPress plugins.

### Deactivation and uninstall cleanup

Deactivating a feature disables its routes, hooks, and UI without deleting stored settings or passkey credentials. Deactivating `passkeys` (or the plugin) cancels pending ceremonies and unschedules both passkey cleanup cron hooks. Deleting a WordPress user while `passkeys` is active removes that user’s credentials, user handle, ceremonies, and `_pwsec_recent_authentication` user meta.

Uninstalling PressWOW Security & Privacy runs `uninstall.php` without bootstrapping the plugin. Uninstall drops all four `{$wpdb->prefix}pwsec_passkey_*` tables, deletes all options matching `pwsec_%`, unschedules `pwsec_passkey_daily_cleanup` and `pwsec_passkey_daily_cleanup_follow_up`, and deletes `_pwsec_recent_authentication` user meta (and iterates paginated sites and deletes `pwsec_%` site meta if Multisite is active).
