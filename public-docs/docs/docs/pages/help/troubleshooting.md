---
# docs-prior-knowledge: Has PressWOW Security & Privacy installed on WordPress 7.2+.
# docs-task: Diagnose and resolve a specific PressWOW Security & Privacy problem starting from what you see in WordPress Admin or the browser.
# docs-goal: Identify the cause, follow numbered steps to fix it, and confirm the fix in WordPress Admin or a private browser window.
# docs-scope: Symptom-headed entries (Cause, Fix, Confirm) covering Passkeys activation failures, missing login button, domain changes, locked profile controls, lost passkey recovery, Maintenance Mode not blocking visitors, broken or password-prompting secret preview links, and WordPress Multisite activation errors.
# docs-out-of-scope: General setup walkthroughs (link to Guides) or internal PHP debugging.
title: Troubleshooting
order: 10
seo:
  description: Diagnose and fix common PressWOW Security & Privacy issues with Passkeys, Maintenance Mode, Secret Preview Link, and WordPress Multisite.
---

Match the symptom you see in WordPress Admin or your browser to diagnose the cause, apply the fix, and confirm that the feature works.

## Passkeys cannot be activated on this site

**Cause:** When **Passkeys** fails activation under **Tools** > **Available Tools**, WordPress deactivates the feature and shows `Passkeys could not be activated.` Activation fails when **Site Address (URL)** does not use `https://` (or a literal loopback address such as `http://localhost`, `http://127.0.0.1`, or `http://[::1]`), when PHP is missing the `mbstring` or `openssl` extension, when your database cannot create InnoDB tables, or when the plugin installation is missing required files.

**Fix:** Check your site address, server requirements, and plugin files by following these steps:

1. In WordPress Admin, open **Settings** > **General** and confirm that **Site Address (URL)** starts with `https://` (or uses `http://localhost`, `http://127.0.0.1`, or `http://[::1]` for local testing) with no query string or fragment. If you update the address, select **Save Changes**.
2. Open **Tools** > **Site Health**, select the **Info** tab, and check **Server** and **Database** to verify that PHP loads the `mbstring` and `openssl` extensions and that your database supports InnoDB tables. Ask your host to enable any missing requirement.
3. If the server meets all requirements, reinstall PressWOW Security & Privacy from an official release package.
4. Open **Tools** > **Available Tools** and select **Activate** next to **Passkeys**.

**Note:** If activation or runtime initialization still fails, an administrator can check the site's PHP error log for a `PressWOW Security Passkeys initialization failed:` message. For storage and reverse-proxy details, see [Developer reference](../reference/developer.md).

**Confirm:** On **Tools** > **Available Tools**, verify that **Passkeys** shows **Deactivate** with no error notice, then open **Users** > **Profile** and check that the **Passkeys** section appears.

## Sign in with passkey does not appear on the login page

**Cause:** The **Sign in with passkey** button appears only on the standard WordPress login page (`/wp-login.php`) when **Passkeys** is active, your browser supports passkeys, and the login page loads over the same secure address configured in **Site Address (URL)**. It does not appear on custom frontend login forms created by themes or other plugins, in browsers without passkey support, or when script optimization blocks the login script.

**Fix:** Verify the feature status, login URL, and browser environment by following these steps:

1. Open **Tools** > **Available Tools** and confirm that **Passkeys** is active and displays no error notices.
2. Open `/wp-login.php` directly using the exact `https://` address shown in **Settings** > **General** under **Site Address (URL)**.
3. Test in a current browser that supports passkeys and has JavaScript enabled.
4. If a caching or optimization plugin defers or combines scripts on the login page, exclude `/wp-login.php` from script optimization and reload the page.

For supported login screens and browser limits, see [Passkeys reference](../reference/features/passkeys.md).

**Confirm:** Open `/wp-login.php` in a private browser window and verify that **Sign in with passkey** appears under the username and password fields.

## Existing passkeys stop working after a domain or URL change

**Cause:** Browsers bind each passkey to the hostname configured in **Site Address (URL)** when you register it. Moving a site to a new domain, adding or removing `www`, or copying a site to a staging URL prevents existing passkeys from matching the new hostname.

**Fix:** Sign in with your WordPress password and register a new passkey on the new domain by following these steps:

1. Open `/wp-login.php` and sign in with your WordPress username and password.
2. Open **Users** > **Profile** and scroll to the **Passkeys** section.
3. Enter your **Current WordPress password** and select **Confirm with password**.
4. Under **Add a passkey**, enter a label and select **Add passkey** to register a passkey for the new domain.
5. Optional: Select **Delete** next to old passkeys from the previous domain so your profile lists only working passkeys.

For the complete enrollment walkthrough, see [Set up and use passkeys](../guides/set-up-and-use-passkeys.md).

**Confirm:** Open `/wp-login.php` in a private browser window, select **Sign in with passkey**, and verify that you sign in to WordPress Admin on the new domain.

## Cannot add, rename, or delete a passkey on your profile

**Cause:** Passkey management controls on **Users** > **Profile** lock automatically 10 minutes after your last identity confirmation in the current browser session. When locked, WordPress shows `Confirm your identity before you add, rename, or delete a passkey.` If you are an administrator viewing another user's profile under **Users** > **All Users**, WordPress allows only **Delete** and hides **Add a passkey** and **Rename**.

**Fix:** Confirm your identity on your own profile, or have the account owner manage their passkeys, by following these steps:

1. On your own profile (**Users** > **Profile**), scroll to the **Passkeys** section.
2. If you already have a registered passkey, select **Confirm with a passkey**; otherwise, enter your **Current WordPress password** and select **Confirm with password**.
3. Complete your **Add passkey**, **Rename**, or **Delete** action within 10 minutes.
4. If you need to add or rename a passkey for another user, ask that user to sign in and update **Users** > **Profile** themselves.

**Confirm:** Verify that **Add a passkey**, **Rename**, and **Delete** appear on **Users** > **Profile** and that your change displays a confirmation message (`Passkey added.`, `Passkey renamed.`, or `Passkey deleted.`).

## Locked out of a passkey account

**Cause:** The device or password manager that stored your passkey is unavailable, or you removed the passkey from your device, although it remains registered on your WordPress account.

**Fix:** Recover access with your WordPress password or have an administrator remove the lost passkey by following these steps:

1. Open `/wp-login.php` and sign in with your WordPress username and password instead of selecting **Sign in with passkey**.
2. If you do not remember your password, on the login page select **Lost your password?** and follow the WordPress password reset email.
3. After signing in, open **Users** > **Profile**, confirm your identity with **Confirm with password**, and select **Delete** next to the lost passkey.
4. If you cannot sign in and want the lost passkey removed right away, ask a site administrator to open **Users** > **All Users**, select your account, scroll to **Passkeys**, and select **Delete** next to the lost passkey.

**Confirm:** Sign in to WordPress Admin and check **Users** > **Profile** to verify that the lost passkey no longer appears in the **Passkeys** table.

## Maintenance Mode is active, but visitors still see the site

**Cause:** Activating **Maintenance Mode** under **Tools** > **Available Tools** makes the feature available, but visitors stay unblocked until you select **Enable Maintenance Mode** and save its settings. You also bypass the maintenance screen if you are signed in to WordPress, if your browser still stores a bypass session cookie from opening the bypass URL earlier in the same browser session, or if a page cache serves cached HTML to anonymous visitors.

**Fix:** Enable maintenance mode, clear any page cache, and test as an anonymous visitor by following these steps:

1. Open **Tools** > **Available Tools** and, under **Maintenance Mode**, select **Settings**.
2. Select **Enable Maintenance Mode**, then select **Save Settings**.
3. Check that the red **Maintenance Mode** badge appears in the WordPress Admin top bar.
4. If your site uses a page cache plugin, hosting cache, or content delivery network, purge the page cache so anonymous visitors reach WordPress.
5. Close any test window that previously opened the bypass URL, because the bypass cookie lasts until that browser session ends.

For full configuration steps and bypass rules, see [Put your site in maintenance mode](../guides/put-your-site-in-maintenance-mode.md) and [Maintenance Mode reference](../reference/features/maintenance-mode.md).

**Confirm:** Open your site's homepage in a fresh private browser window without the bypass query parameter and verify that you see the **Maintenance** message instead of your live site.

## Secret preview link shows a 404 page or asks for a password

**Cause:** A secret preview link returns a `404` page when **Secret Preview Link** is inactive, when the post has not been saved or no longer exists, when the shared URL is missing its `p` or `access` query parameters, or when WordPress security keys and salts changed after you copied the link. If the link opens a password form instead of the content, the post has WordPress password protection enabled, which Secret Preview Link preserves.

**Fix:** Confirm the feature and post state, then copy a fresh link by following these steps:

1. Open **Tools** > **Available Tools** and confirm that **Secret Preview Link** is active.
2. Open the post or page in WordPress Admin and make sure it is not in the Trash. If it is a new unsaved draft, save it first.
3. In the Gutenberg top toolbar, select **Copy secret preview link** (or, in the list view row actions menu, select **Copy Secret Preview Link**), then share the full URL without trimming its query string.
4. If the page prompts for a password, share the post password with the reviewer or, in the editor's **Status** settings, remove password protection.

For supported statuses and revocation rules, see [Secret Preview Link reference](../reference/features/secret-preview-link.md).

**Confirm:** Open the copied URL in a private browser window and verify that the unpublished content loads without signing in to WordPress. If you kept password protection enabled, verify that entering the post password loads the content.

## Plugin cannot be activated on WordPress Multisite

**Cause:** PressWOW Security & Privacy supports single-site WordPress installations only. Activating it on a WordPress Multisite network fails with `PressWOW Security & Privacy does not support WordPress Multisite.`

**Fix:** Move PressWOW Security & Privacy to a single-site installation by following these steps:

1. Remove PressWOW Security & Privacy from your WordPress Multisite network.
2. Install and activate PressWOW Security & Privacy on a single-site WordPress 7.2 or later installation.

**Confirm:** On the single-site WordPress installation, open **Plugins** > **Installed Plugins**, activate **PressWOW Security & Privacy**, and open **Tools** > **Available Tools** to verify that the **Security & Privacy Features** table appears.
