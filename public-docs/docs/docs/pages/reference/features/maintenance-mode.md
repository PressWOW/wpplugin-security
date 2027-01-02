---
# docs-prior-knowledge: Knows how to open Tools > Available Tools in WordPress Admin.
# docs-task: Look up every setting, default value, validation rule, blocking rule, bypass rule, and limit of Maintenance Mode.
# docs-goal: Configure and predict Maintenance Mode behavior across frontend pages, REST API, XML-RPC, Passkeys login, Secret Preview Link, and PressWOW Multi-Language.
# docs-scope: Activation under Tools > Available Tools; two-step enablement; complete 4-column settings table (Enable Maintenance Mode, Maintenance Message, Retry-After Delay, Bypass Parameter with defaults, clamping, sanitization, and reserved p/access fallback); admin bar badge and Open Bypass URL; frontend 503, REST 503 with Passkeys login exemption, and XML-RPC blocking; bypass paths and browser session behavior; PressWOW Multi-Language message translation; Secret Preview Link auto-bypass; deactivation behavior; and limits.
# docs-out-of-scope: First-time walkthrough (link to Put your site in maintenance mode), or option keys, cookie attributes, Abilities schema, and PHP filters (link to Developer reference).
# docs-screenshot: ../../guides/maintenance-mode-settings.png - WordPress 7.2 wp-env (en_US, default light theme, 1280px desktop) at tools.php?pwsec_settings=maintenance-mode#pwsec-feature-maintenance-mode with Maintenance Mode active and its inline Settings panel open showing Enable Maintenance Mode (checked), Maintenance Message, Retry-After Delay (1800), Bypass Parameter (bypass), and Save Settings.
# docs-screenshot: ../../guides/maintenance-mode-admin-bar.png - WordPress 7.2 wp-env (en_US, default light theme, 1280px desktop) showing the WordPress Admin top bar with the red Maintenance Mode badge hovered open and the Open Bypass URL submenu item visible.
title: Maintenance Mode
order: 10
seo:
  description: Complete reference for Maintenance Mode in PressWOW Security & Privacy, including settings, defaults, HTTP 503 behavior, bypass rules, and limits.
---

Maintenance Mode returns a temporary HTTP `503` maintenance response to anonymous visitors. Signed-in WordPress users and visitors with a bypass link continue to view the site.

For a walkthrough in WordPress Admin, see [Put your site in maintenance mode](../../guides/put-your-site-in-maintenance-mode.md). For the `presswow-security/get-maintenance-status` ability, PHP bypass filter, cookie attributes, and stored option schema, see [Developer reference](../developer.md).

## Activation and access

If you are an administrator with the `manage_options` capability, manage Maintenance Mode from the **Security & Privacy Features** table under **Tools** > **Available Tools**. On the **Plugins** screen, you can also select **Settings** under **PressWOW Security & Privacy** to jump directly to this table.

Activating the feature makes its **Settings** panel available without blocking visitors yet. Visitors receive maintenance responses only after you select and save **Enable Maintenance Mode**:

1. Under **Tools** > **Available Tools**, go to the **Maintenance Mode** row and select **Activate**. WordPress activates the feature and displays a **Settings** link in the row.
2. In the **Maintenance Mode** row, select **Settings**.
3. Next to **Enable Maintenance Mode**, select **Enabled**.
4. Select **Save Settings**. WordPress confirms the save and starts returning maintenance responses to anonymous visitors.

## Settings

To open the inline settings panel, go to **Tools** > **Available Tools**, find the **Maintenance Mode** row, and select **Settings**.

![The Maintenance Mode row under Tools > Available Tools with its inline Settings panel open, showing Enable Maintenance Mode selected, a Maintenance Message text area, Retry-After Delay set to 1800, Bypass Parameter set to bypass, and the Save Settings button.](../../guides/maintenance-mode-settings.png)

All four Maintenance Mode settings take effect only while the feature is active.

| Setting | Default | Values and behavior | Effect |
| --- | --- | --- | --- |
| **Enable Maintenance Mode** | `Off` (cleared) | Boolean checkbox (**Enabled**). Turns maintenance blocking on or off while Maintenance Mode is active. | When you select and save this setting, WordPress blocks anonymous frontend, REST API, and XML-RPC requests unless bypassed, and displays the red **Maintenance Mode** badge in the WordPress Admin bar. |
| **Maintenance Message** | `We will be back shortly.` | Multi-line plain text. WordPress does not render HTML; it strips tags on save and escapes special characters on output. | WordPress displays this text on the frontend `503` **Maintenance** page and returns it as the error message in blocked REST API responses. |
| **Retry-After Delay** | `1800` (30 minutes) | Integer seconds from `60` to `86400` (24 hours), using a step of `60`. Non-numeric values fall back to `1800`; WordPress clamps values outside `60` to `86400` to the nearest bound on save. | WordPress sends this value in the HTTP `Retry-After` response header on blocked frontend and REST API responses. |
| **Bypass Parameter** | `bypass` | Lowercase ASCII key normalized to letters, digits, hyphens, and underscores. Empty values or the reserved names `p` and `access` fall back to `bypass`. Presence-only query parameter (`?bypass` or `?bypass=anything`); WordPress ignores its value. | Sets the query parameter that grants an anonymous visitor a browser-session bypass and populates **Open Bypass URL** and secret preview links. |

## WordPress Admin bar controls

While Maintenance Mode is active and **Enable Maintenance Mode** is selected, signed-in users who see the WordPress Admin bar see a red **Maintenance Mode** badge on both WordPress Admin and frontend screens.

![The WordPress Admin bar with the red Maintenance Mode badge hovered open, revealing the Open Bypass URL submenu item.](../../guides/maintenance-mode-admin-bar.png)

The admin bar menu provides two links:

- **Maintenance Mode**: Opens the **Maintenance Mode** inline settings panel under **Tools** > **Available Tools** (accessible to administrators with `manage_options`).
- **Open Bypass URL**: Opens the site’s home URL with the configured **Bypass Parameter** appended (for example, `/?bypass`).

## Request blocking behavior

When Maintenance Mode is active and enabled, WordPress blocks anonymous requests across three surfaces and keeps WordPress Admin and the login screen reachable.

- **Frontend pages**: Returns HTTP `503`, the configured `Retry-After` header, and no-cache headers. Visitors see a plain WordPress page titled **Maintenance** that displays **Maintenance Message** without a back link.
- **REST API**: Returns HTTP `503` with **Maintenance Message** as the error message, the configured `Retry-After` header, and no-cache headers (`Cache-Control: no-store, no-cache, must-revalidate, max-age=0` and `Pragma: no-cache`) for anonymous requests. If an earlier authentication check already rejected a request, Maintenance Mode leaves that error intact. Anonymous Passkeys sign-in requests are exempt from blocking so users can sign in with a passkey during maintenance without receiving a bypass cookie.
- **XML-RPC**: Disables XML-RPC for anonymous requests that do not have a bypass.

## Bypass rules

Three paths let requests through while Maintenance Mode is enabled:

- **Signed-in WordPress users**: Any signed-in WordPress user bypasses Maintenance Mode automatically on the frontend, REST API, and XML-RPC.
- **Bypass query parameter**: Opening any site URL with the configured **Bypass Parameter** (such as `https://example.com/?bypass` or `https://example.com/about/?bypass=1`) bypasses Maintenance Mode for that request and sets a browser-session cookie. The visitor can browse the rest of the site without repeating the parameter until the browser session closes.
- **Programmatic bypass**: Developers can allow specific automated requests (such as health checks) to bypass Maintenance Mode with the PHP filter documented in [Developer reference](../developer.md).

## Integration with other features and plugins

Maintenance Mode integrates automatically with these features and plugins:

- **Secret Preview Link**: While Maintenance Mode is active and enabled, every generated secret preview link includes the configured **Bypass Parameter** so reviewers can open unpublished content during maintenance. For details, see [Secret Preview Link](./secret-preview-link.md).
- **PressWOW Multi-Language**: When PressWOW Multi-Language is active in either linked mode or integrated mode, **Maintenance Message** is translatable for each language so visitors see the notice in the active language. **Enable Maintenance Mode**, **Retry-After Delay**, and **Bypass Parameter** remain site-wide.

## Deactivation and limits

Under **Tools** > **Available Tools**, selecting **Deactivate** in the **Maintenance Mode** row stops all maintenance blocking and removes the admin bar badge immediately. Deactivating the feature preserves your saved settings, including whether **Enable Maintenance Mode** remains selected. If you reactivate Maintenance Mode later with **Enable Maintenance Mode** still selected, blocking resumes immediately.

Keep these limits in mind when planning maintenance windows:

- **Single-site WordPress only**: PressWOW Security & Privacy does not support WordPress Multisite.
- **Not a security credential**: **Bypass Parameter** is a convenience switch for previewing a site during updates, not a secret or access-control mechanism. Anyone who knows or guesses the parameter name can view the site.
- **Page caches and CDNs**: Full-page server caches, caching plugins, or content delivery networks (CDNs) that serve cached HTML before WordPress runs may continue serving cached pages to anonymous visitors until you purge the cache.
