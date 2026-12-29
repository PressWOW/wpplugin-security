# Integration

PressWOW Security & Privacy exposes plugin constants, feature options, REST routes, WordPress Abilities, DataViews entity actions, actions, and filters. It does not call classes from other PressWOW plugins, and production dependencies plus Composer runtime classes are scoped under `PressWOW\Security\Vendor`. PHP classes, tables, serialized credential sources, DOM selectors, and JS globals are internal.

## Constants, options, and updates

Bootstrap constants: `PWSEC_VERSION`, `PWSEC_FILE`, `PWSEC_PATH`, `PWSEC_URL`, `PWSEC_BASENAME`.
Console updates: `Update URI: https://console.presswow.com/plugins/presswow-security` reads `PW_CONSOLE_USER` and `PW_CONSOLE_LICENSE` at request time, disables redirects, and checks SHA-256 digests.

- `pwsec_active_features`: autoloaded array of active feature slugs (`passkeys`, `maintenance-mode`, `secret-preview-link`); unknown or duplicate slugs are ignored on read and pruned on write.
- `pwsec_feature_maintenance_mode_settings`: non-autoloaded array holding `pwsec_maintenance_mode_enabled` (`false`), `pwsec_maintenance_mode_message` (`We will be back shortly.`), `pwsec_maintenance_mode_retry_after` (`1800`, `60..86400`), and `pwsec_maintenance_mode_bypass_parameter` (`bypass`; `sanitize_key()`, with empty/`p`/`access` falling back to `bypass`). Unknown keys survive saves; do not depend on option autoload state.
- `pwsec_passkey_schema_version`: autoloaded installed Passkeys schema version (`5`), created only while `passkeys` is active.

## Multilingual maintenance message

At plugin file load, Security registers this option path via `pwmlang_option_paths`:

```php
array(
	'option' => 'pwsec_feature_maintenance_mode_settings',
	'path'   => 'pwsec_maintenance_mode_message',
	'type'   => 'string',
)
```

Normal `get_option()` and `update_option()` calls honor PressWOW Multi-Language's current language context (`pwmlang_with_language()`) in both linked and integrated content modes without translation-group APIs. When no multilingual provider filters the option, Maintenance Mode uses the stored setting value directly.

## REST routes

Namespace: `pwsec/v1`. Routes centrally emit `Cache-Control: no-store, private` and `Pragma: no-cache` across the entire namespace (even when Passkeys is inactive). Cookie-authenticated routes verify `X-WP-Nonce`; application passwords authenticate through core without a nonce but cannot establish session-bound recent-authentication proofs (`600s` TTL). When Maintenance Mode is active and enabled, `POST /passkeys/authentication/start` and `POST /passkeys/authentication/finish` are exempt from the REST 503 block without setting a bypass cookie. Payload bounds: start, rename, delete, and password-confirmation JSON <= `4,096` bytes; WebAuthn finish JSON <= `65,536` bytes; scalar values <= `4,096` bytes (`attestationObject` <= `65,536` bytes); tokens <= `128` ASCII chars; passkey labels <= `100` chars; redirect targets <= `2,048` bytes.

### Preview links

- `GET /preview-link/{id}`: requires global `edit_posts` and per-post `edit_post` (`403` if denied, `404` if post absent). Returns `{"url": "..."}` containing `p`, deterministic 12-char `access`, and any `pwsec_secret_preview_link_query_args` additions (Maintenance Mode adds its bypass key when active and enabled). The block editor uses a localized fallback URL for the same post only on network/transport failure.

### Passkeys login, enrollment, and management

| Method and Route | Request | Requirements and behavior |
| --- | --- | --- |
| `POST /passkeys/authentication/start` | Optional `remember` (bool), `redirect` (string <= 2,048B) | Public, `auth_start` quota, same-origin `Origin` check when header present. Returns `{ token, options }` for usernameless `allowCredentials` without setting cookies. |
| `POST /passkeys/authentication/finish` | `{ token, response }` | Public, `auth_finish` quota, same-origin `Origin` check when header present. Consumes ceremony first, logs user in persistently when `remember: true`, replaces unsafe redirects with `admin_url()`. |
| `POST /passkeys/registration/start` | Optional `label` (<= 100 chars) | Current user, `edit_user` on self, recent authentication, `auth_finish` quota. Self-service only. |
| `POST /passkeys/registration/finish` | `{ token, response }` | Same as start plus matching session-bound registration ceremony. |
| `GET /passkeys/credentials/{user_id}` | Empty | Authenticated user with `edit_user` for target. |
| `POST /passkeys/credentials/{user_id}/{credential_id}/rename` | `{ label }` | Target must be current user with `edit_user` and recent authentication (`credential_id` is internal DB row ID). Does not consume `auth_finish`. |
| `POST /passkeys/credentials/{user_id}/{credential_id}/delete` | `{}` | Target `edit_user`; requires recent authentication for owner self-deletion (`actor_id === target_id`), skipped for non-owner admin deletion. Does not consume `auth_finish`. |
| `POST /passkeys/recent-authentication/password` | `{ password }` | Current user with `edit_user` on self, `auth_finish` quota. |
| `POST /passkeys/recent-authentication/passkey/start` | `{}` | Same as password confirmation, requires >= 1 credential, `auth_finish` quota. |
| `POST /passkeys/recent-authentication/passkey/finish` | `{ token, response }` | Same as start plus matching session ceremony. |

Profile UI renders three modes: `owner_editable` (valid proof), `owner_read_only` (locked owner), and `administrator_delete` (non-owner with `edit_user`; delete only, no enrollment or rename).

Login script (`wp-login.php` `login` action only, including reauth and interim login) waits for a click on **Sign in with passkey**, sends `remember: true`, supports `interim-login-success` iframe handshake without re-enqueueing the login script, stays quiet on prompt cancellation, and displays a generic inline error on real failures while preserving password login.

## WordPress Abilities API and entity actions

Category `presswow-security` registers read-only REST-exposed abilities (`public: true`, `show_in_rest: true`) when their owning features are active:

| Feature and ability | Input | Output | Permissions and errors |
| --- | --- | --- | --- |
| `maintenance-mode`: `presswow-security/get-maintenance-status` | `{}` | `{ enabled, message, retry_after, bypass_parameter }` | Requires `manage_options`. |
| `secret-preview-link`: `presswow-security/get-preview-link` | `{ post_id: int >= 1 }` | `{ post_id, url }` | Requires `edit_posts` and per-post `edit_post`; `pwsec_preview_link_not_found` (`404`) when missing. |

When `secret-preview-link` is active, it registers the `pwsec-secret-preview-link` DataViews entity action (`origin: 'presswow-security'`, `supportsBulk: false`) on viewable REST-exposed post types the user can edit, backed by `presswow-security-secret-preview-link-entity-actions` (`features/secret-preview-link/assets/js/entity-actions.js`).

## Actions and filters

Actions:

- `pwsec_plugin_deactivating` (no arguments)
- `pwsec_feature_deactivated`: `( string $slug )` (fires via `update_option_pwsec_active_features` for both manager and direct option updates)
- `pwsec_feature_activated_{$slug}` (no arguments)
- `pwsec_feature_deactivated_{$slug}` (no arguments)
- `pwsec_passkey_registered`: `( int $user_id, int $record_id )`
- `pwsec_passkey_renamed`: `( int $user_id, int $record_id )` (fires only when label changes)
- `pwsec_passkey_deleted`: `( int $user_id, int $record_id, int $actor_user_id )`
- `pwsec_passkey_authenticated`: `( int $user_id, int $record_id )` (after auth cookie and `wp_login`)
- `pwsec_passkey_counter_regression`: `( int $user_id )`

Filters:

- `pwsec_maintenance_mode_should_bypass`: `( bool $should_bypass )`; returning `true` sets `pwsec_maintenance_bypass` session cookie (`HttpOnly`, `SameSite=Lax`, path `/`, `Secure` on HTTPS).
- `pwsec_secret_preview_link_query_args`: `( array $query_args, \WP_Post $post )`; non-array results are ignored and canonical `p` / `access` are reasserted afterward.
- `pwsec_client_address`: `( string $default, array $server )`; `$default` is `REMOTE_ADDR` or `'unavailable'`. Must return a valid IPv4/IPv6 string or falls back to `$default`.
- `pwsec_passkey_creation_timeout` and `pwsec_passkey_request_timeout`: `( int $milliseconds )`, default `120000`, integers clamped to `60000..300000` (other types fall back to `120000`).

Core authentication filter invoked on verified passkey assertions: `wp_authenticate_user` (`WP_User`, empty password), followed by `wp_login` on session creation.

## Canonical domain, single-site, and inactive behavior

- Passkeys RP ID and origin derive strictly from `home_url('/')` (ASCII hostname, exact scheme/host/port, no subdirectory path, HTTPS required outside loopback hosts, no subdomain origins). Changing the hostname invalidates existing passkeys; changing scheme/port invalidates in-flight ceremonies.
- Multisite activation and initialization are blocked. Mapped domains, front-end login forms, and authenticator allowlists are unsupported.
- When inactive, features register no routes, hooks, or UI (`passkeys` cancels pending ceremonies on deactivation while keeping durable records; `maintenance-mode` leaves requests, REST, and `xmlrpc_enabled` untouched). User deletion while `passkeys` is active removes that user's credentials, handle, ceremonies, and recent-authentication meta.
