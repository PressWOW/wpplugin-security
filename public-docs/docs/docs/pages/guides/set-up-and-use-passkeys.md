---
# docs-prior-knowledge: Knows how to open Tools and Users > Profile in WordPress Admin.
# docs-task: Activate Passkeys, confirm identity on your profile, enroll a passkey, sign in with it on the WordPress login screen, rename or delete a passkey, and remove a lost passkey for another user as an administrator.
# docs-goal: Enroll a working passkey, sign in without typing a password while keeping WordPress password login intact, and manage passkeys safely.
# docs-scope: Prerequisites (single-site WordPress, HTTPS Site Address or localhost for local testing, passkey-capable browser); activating Passkeys under Tools > Available Tools; confirming identity under Users > Profile (10-minute unlocked window); adding a labeled passkey; signing in via Sign in with passkey on the login page; renaming and deleting your own passkeys; removing another user's passkey as an administrator; and password recovery fallback. Zero WebAuthn protocol, database table, or REST payload internals.
# docs-out-of-scope: Exhaustive reference tables or edge-case specifications (link to Passkeys reference), custom hooks or REST routes (link to Developer reference), or error-log diagnostics (link to Troubleshooting).
# docs-screenshot: passkeys-profile-confirm.png | profile.php for a user with registered passkeys and no recent-authentication proof; 1280px desktop, en_US light theme; cropped to the Passkeys section showing Confirm with a passkey, Current WordPress password, Confirm with password, and the read-only passkey table.
# docs-screenshot: passkeys-profile-manage.png | profile.php after confirming identity; 1280px desktop, en_US light theme; cropped to the Passkeys section showing Add a passkey, the label input, Add passkey, and the registered passkeys table with editable labels, Rename, and Delete buttons.
# docs-screenshot: passkeys-login-button.png | wp-login.php with Passkeys active in a passkey-capable Chromium browser; 1280px desktop, en_US light theme; cropped to the login box showing Username or Email Address, Password, Sign in with passkey, Remember Me, and Log In.
# docs-screenshot: passkeys-admin-delete.png | user-edit.php?user_id=<id> opened by an administrator for another user with a registered passkey; 1280px desktop, en_US light theme; cropped to the Passkeys section showing the read-only label and Delete button only.
title: Set up and use passkeys
order: 10
seo:
  description: Activate Passkeys in PressWOW Security & Privacy, enroll a passkey on your WordPress profile, sign in without a password, and manage registered passkeys.
---

Passkeys let you sign in to WordPress with your device biometrics, screen lock, password manager, or hardware security key instead of typing a password. Your WordPress password and password reset options stay active as a fallback.

## Prerequisites

Before you activate **Passkeys**, make sure your site and browser meet these requirements:

- A single-site installation of WordPress 7.2 or later with PressWOW Security & Privacy active.
- An HTTPS **Site Address (URL)** under **Settings** > **General** (for local testing, `localhost`, `127.0.0.1`, or `[::1]` also works).
- A browser and device, password manager, or security key that supports passkeys.

## Activate Passkeys

Enable the feature in WordPress Admin before users add passkeys to their profiles.

1. In WordPress Admin, select **Tools** > **Available Tools**.
2. In the **Security & Privacy Features** table, find **Passkeys** and select **Activate**.

WordPress reloads the screen and shows **Deactivate** under **Passkeys**. The feature needs no additional configuration.

If WordPress displays `Passkeys could not be activated.` and leaves the feature inactive, see [Troubleshooting](../help/troubleshooting.md) to resolve the requirement that failed.

## Confirm your identity and add a passkey

Each user manages passkeys on their own WordPress profile. Before you add, rename, or delete a passkey, you must confirm your identity. Confirming your identity keeps passkey management unlocked for 10 minutes in your current WordPress session. If you already signed in with a passkey within the past 10 minutes, the section opens unlocked and you can skip step 2.

![The Passkeys section on a WordPress user profile in locked state, showing Confirm with a passkey, the Current WordPress password field, Confirm with password, and a read-only table listing two passkeys.](./passkeys-profile-confirm.png)

1. In WordPress Admin, select **Users** > **Profile**, then scroll to the **Passkeys** section.
2. If passkey management is locked, in **Current WordPress password**, enter your password and select **Confirm with password** (or press **Enter**). If you already have a passkey registered on this account, you can select **Confirm with a passkey** instead and complete your device’s passkey prompt. WordPress reloads the profile page with passkey management unlocked.
3. Optional: In the **Add a passkey** field, enter a label of up to 100 characters (for example, `Work laptop` or `Security key`) so you can recognize the device later.
4. Select **Add passkey** (or press **Enter** in the label field).
5. Complete your browser or device prompt to create and verify the passkey.

WordPress displays `Passkey added.`, reloads the profile page, and adds the passkey to the table with its **Label**, **Passkey type**, **Created** date, **Last used** date, and **Rename** and **Delete** buttons.

![The Passkeys section on a WordPress user profile in unlocked state, showing the Add a passkey field, the Add passkey button, and a table with editable Label fields and Rename and Delete buttons for each registered passkey.](./passkeys-profile-manage.png)

## Sign in with a passkey

After you add a passkey to your profile, you can use it on the WordPress login page.

1. Open your WordPress login page in a browser that supports passkeys.
2. Between **Password** and **Log In**, select **Sign in with passkey**. WordPress starts the passkey prompt only after you select the button.
3. Complete your device’s passkey prompt.

![The WordPress login box with Username or Email Address and Password fields, the Sign in with passkey button between Password and Remember Me, and the Log In button.](./passkeys-login-button.png)

WordPress signs you in and redirects you to WordPress Admin or your requested page. Signing in with a passkey also unlocks passkey management on **Users** > **Profile** for 10 minutes.

If you cancel your device’s prompt, the login page returns to the standard form with no error message so you can try again or enter your password. Standard WordPress password sign-in and **Lost your password?** account recovery always remain available.

## Rename or delete your passkeys

You can update passkey labels or remove passkeys you no longer use from your profile.

1. In WordPress Admin, select **Users** > **Profile** and scroll to **Passkeys**. If passkey management is locked, confirm your identity first.
2. Update or remove a passkey in the table.
   - To rename a passkey, in the **Label** column, enter a new label (up to 100 characters) and select **Rename**. WordPress saves the label and displays `Passkey renamed.`.
   - To delete a passkey, in that passkey’s row, select **Delete**, then confirm the browser prompt. WordPress displays `Passkey deleted.` and removes the passkey from the table.

**Note:** Deleting a passkey removes it from your WordPress account only. The passkey stays in your device or password manager until you delete it there as well.

## Remove a passkey for another user

Administrators can delete lost or outdated passkeys from another user’s account without confirming identity. They cannot add or rename passkeys on another user’s behalf.

1. In WordPress Admin, select **Users** > **All Users**, then select the account whose passkey you want to remove.
2. Scroll to the **Passkeys** section.
3. Next to the passkey you want to remove, select **Delete**, then confirm the browser prompt.

WordPress removes the passkey from that account and reloads the profile page.

![The Passkeys section on another user’s WordPress profile opened by an administrator, showing a table with a read-only Label column and a Delete button in the Actions column.](./passkeys-admin-delete.png)

## Next steps

Use these pages for full specifications or help when something does not work as expected:

- Read about every profile state, login rule, and limit in the [Passkeys reference](../reference/features/passkeys.md).
- Diagnose activation errors, missing login buttons, or domain changes in [Troubleshooting](../help/troubleshooting.md).
