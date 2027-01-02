---
# docs-prior-knowledge: Knows how to open Tools > Available Tools in WordPress Admin.
# docs-task: Activate Maintenance Mode, configure its visitor message, retry delay, and bypass parameter, turn maintenance mode on, preview the site with the bypass URL, and turn maintenance mode off when ready.
# docs-goal: Restrict anonymous visitors to a maintenance page while signed-in editors, reviewers with a bypass link or secret preview link, and users signing in with passkeys continue to work, verified in a private browser window.
# docs-scope: Activating Maintenance Mode under Tools > Available Tools; opening inline Settings; configuring Enable Maintenance Mode, Maintenance Message, Retry-After Delay, and Bypass Parameter; saving with Save Settings; using the red Maintenance Mode admin bar badge and Open Bypass URL; confirming the 503 maintenance page and bypass URL in a private browser window; brief note on translating Maintenance Message with PressWOW Multi-Language and passkey/preview compatibility; and turning maintenance mode off afterward. Zero option keys, filter names, or internal cookie/REST details.
# docs-out-of-scope: Complete settings table with clamping or reserved-parameter edge cases (link to Maintenance Mode reference), or programmatic Abilities and filters (link to Developer reference).
# docs-screenshot: maintenance-mode-settings.png | tools.php?pwsec_settings=maintenance-mode#pwsec-feature-maintenance-mode with Maintenance Mode active and its inline Settings panel open; 1280px desktop, en_US light theme; cropped to the Maintenance Mode row and inline settings form showing Enable Maintenance Mode checked, Maintenance Message, Retry-After Delay set to 1800, Bypass Parameter set to bypass, and Save Settings.
# docs-screenshot: maintenance-mode-admin-bar.png | WordPress Admin top bar while Maintenance Mode is enabled with the red Maintenance Mode badge hovered open; 1280px desktop, en_US light theme; cropped to the top admin bar and Open Bypass URL submenu item.
# docs-screenshot: maintenance-mode-visitor-screen.png | Anonymous frontend request while Maintenance Mode is enabled; 1280px desktop, en_US light theme; cropped to the WordPress 503 maintenance message box showing the configured plain-text message.
title: Put your site in maintenance mode
order: 20
seo:
  description: Activate and configure Maintenance Mode in PressWOW Security & Privacy, test the visitor 503 page and bypass URL, and disable maintenance mode when finished.
---

Maintenance Mode shows a temporary maintenance page to anonymous visitors while you update your site. Signed-in WordPress users keep full access, and reviewers with a bypass link can preview the live site without signing in.

## Prerequisites

Before you activate **Maintenance Mode**, make sure you meet these prerequisites:

- An administrator account on a single-site installation of WordPress 7.2 or later.
- PressWOW Security & Privacy installed and active.

## Activate Maintenance Mode

Activate the feature in WordPress Admin before you configure its settings. Activating **Maintenance Mode** does not block visitors until you select **Enabled** next to **Enable Maintenance Mode** in the feature’s settings.

1. In WordPress Admin, select **Tools** > **Available Tools**.
2. In the **Security & Privacy Features** table, find **Maintenance Mode** and select **Activate**.

WordPress reloads the screen and shows **Deactivate** and **Settings** under **Maintenance Mode**.

## Configure and enable maintenance mode

Turn on maintenance mode and set the message that anonymous visitors see.

1. In the **Maintenance Mode** row, select **Settings**. The inline settings panel opens under the row.
2. Next to **Enable Maintenance Mode**, select **Enabled**.
3. In **Maintenance Message**, enter the plain-text message to display to anonymous visitors (the default is `We will be back shortly.`).
4. Optional: In **Retry-After Delay**, enter the number of seconds visitors and search engines should wait before trying again (the default is `1800`).
5. Optional: In **Bypass Parameter**, enter the query parameter name used to bypass maintenance mode (the default is `bypass`). WordPress checks only whether the parameter is present and ignores any value attached to it, so treat the resulting bypass URL as a convenience link rather than a security control.
6. Select **Save Settings**.

WordPress displays `Settings saved.` and adds a red **Maintenance Mode** badge to the top admin bar.

![The Maintenance Mode row in the Security & Privacy Features table with its inline Settings panel open, showing Enable Maintenance Mode selected, Maintenance Message set to We are performing scheduled updates and will be back shortly., Retry-After Delay set to 1800, Bypass Parameter set to bypass, and the Save Settings button.](./maintenance-mode-settings.png)

## Preview the site and share a bypass link

When you need to preview the frontend as an anonymous visitor or let a reviewer inspect the site without a WordPress account, use the bypass URL.

1. In the WordPress Admin top bar, point to the red **Maintenance Mode** badge.
2. Select **Open Bypass URL**.

![The WordPress Admin top bar with the red Maintenance Mode badge open, showing the Open Bypass URL submenu item underneath it.](./maintenance-mode-admin-bar.png)

WordPress opens your site home page with the bypass parameter appended, such as `https://example.com/?bypass` (or your custom parameter name). Copy that URL to share it with reviewers. Opening any URL on your site with the bypass parameter lets an anonymous visitor browse the live site for the rest of their browser session.

## Confirm maintenance mode in a private browser window

Verify both the visitor maintenance page and the bypass URL in a browser window where you are not signed in to WordPress.

1. Open a fresh private browser window.
2. Go to your site URL without the bypass parameter, such as `https://example.com/`. Confirm that WordPress displays your **Maintenance Message** instead of your live site (returning an HTTP `503` maintenance response).
3. In the same private browser window, open your bypass URL, such as `https://example.com/?bypass`. Confirm that your live site loads and that you can open other pages on the site for the rest of that browser session.

![The WordPress maintenance page showing a white bordered box on a light gray background with the plain-text message We are performing scheduled updates and will be back shortly.](./maintenance-mode-visitor-screen.png)

## Access during maintenance mode

While maintenance mode is active, these workflows continue to work automatically:

- **Signed-in users:** Anyone signed in to WordPress keeps full access to WordPress Admin and the frontend.
- **Passkeys sign-in:** Users who sign in with **Passkeys** can still sign in on the WordPress login page.
- **Secret Preview Link:** Reviewers who open a **Secret Preview Link** URL copied while maintenance mode is enabled can view that unpublished content without needing a separate bypass link. Preview links copied before you enable maintenance mode return `503` unless you copy a fresh link or append the bypass parameter.
- **Multilingual messages:** If PressWOW Multi-Language is active on your site, you can translate **Maintenance Message** for each language and keep **Enable Maintenance Mode**, **Retry-After Delay**, and **Bypass Parameter** shared site-wide.

## Turn maintenance mode off

Turn maintenance mode off from the admin bar or the feature’s settings when you finish your updates.

1. In the WordPress Admin top bar, select the red **Maintenance Mode** badge (or select **Tools** > **Available Tools**, and in the **Maintenance Mode** row, select **Settings**).
2. Next to **Enable Maintenance Mode**, clear **Enabled**.
3. Select **Save Settings**.

WordPress displays `Settings saved.` and removes the red **Maintenance Mode** badge from the top admin bar. Open your site in a fresh private browser window without the bypass parameter to confirm that the live site loads.

## Next steps

Use these pages for full setting details or help when maintenance mode does not behave as expected:

- Read about every setting, default value, validation rule, and limit in the [Maintenance Mode reference](../reference/features/maintenance-mode.md).
- Diagnose cases where visitors still see the live site in [Troubleshooting](../help/troubleshooting.md).
