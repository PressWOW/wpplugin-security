---
# docs-prior-knowledge: Knows how to open Tools > Available Tools and Users > Profile in WordPress Admin.
# docs-task: Look up every requirement, UI screen, profile mode, control, login behavior, domain rule, and limit of Passkeys.
# docs-goal: Understand and predict every aspect of Passkeys activation, enrollment, login, profile management, and account recovery in WordPress Admin.
# docs-scope: Activation under Tools > Available Tools and activation requirements (single-site, HTTPS or literal loopback Site Address, PHP mbstring/openssl, InnoDB tables); confirmation that Passkeys has no settings under Tools; Login screen controls and behavior (standard login, reauth, interim, Customizer, click-to-start, discoverable credentials, required user verification, persistent session, quiet cancel vs inline error, password fallback, Maintenance Mode exemption); complete 4-column UI controls and profile modes table (owner locked, owner unlocked for 10 minutes, administrator delete-only, 100-char label limit, Passkey type labels, delete confirmation); domain/origin binding; deactivation and user deletion behavior; and limits.
# docs-out-of-scope: Step-by-step walkthrough (link to Set up and use passkeys), or database tables, WebAuthn protocol internals, rate limits, REST routes, and PHP hooks (link to Developer reference).
# docs-screenshot: ../../guides/passkeys-login-button.png | wp-login.php with Passkeys active in a passkey-capable Chromium browser; 1280px desktop, en_US light theme; cropped to the login box showing Username or Email Address, Password, Sign in with passkey, Remember Me, and Log In.
# docs-screenshot: ../../guides/passkeys-profile-confirm.png | profile.php for a user with registered passkeys and no recent-authentication proof; 1280px desktop, en_US light theme; cropped to the Passkeys section showing Confirm with a passkey, Current WordPress password, Confirm with password, and the read-only passkey table.
# docs-screenshot: ../../guides/passkeys-profile-manage.png | profile.php after confirming identity; 1280px desktop, en_US light theme; cropped to the Passkeys section showing Add a passkey, the label input, Add passkey, and the registered passkeys table with editable labels, Rename, and Delete buttons.
# docs-screenshot: ../../guides/passkeys-admin-delete.png | user-edit.php?user_id=<id> opened by an administrator for another user with a registered passkey; 1280px desktop, en_US light theme; cropped to the Passkeys section showing the read-only label and Delete button only.
title: Passkeys
order: 20
seo:
  description: Complete reference for Passkeys in PressWOW Security & Privacy, including site requirements, login behavior, profile management modes, domain rules, and limits.
---

**Passkeys** lets you sign in on the standard WordPress login screen without typing a password and gives each user passkey management controls on their WordPress profile. For a step-by-step walkthrough, see [Set up and use passkeys](../../guides/set-up-and-use-passkeys.md). For REST endpoints, PHP hooks, rate limits, and storage details, see [Developer reference](../developer.md).

## Activation and site requirements

Administrators activate **Passkeys** under **Tools** > **Available Tools** in the **Security & Privacy Features** table. **Passkeys** has no feature-level settings under **Tools** > **Available Tools**; once activated, it adds controls to the WordPress login screen and user profiles automatically.

When you select **Activate**, WordPress checks these requirements automatically:

- **Single-site WordPress 7.2 or later:** **Passkeys** does not support WordPress Multisite installations.
- **Valid Site Address (URL):** **Site Address (URL)** under **Settings** > **General** must use `https://`. For local testing, **Passkeys** accepts `http://` only on literal loopback hosts (`localhost`, `127.0.0.1`, or `[::1]`). The URL cannot include embedded credentials, a query string, or a fragment.
- **PHP extensions:** PHP must load both the `mbstring` and `openssl` extensions.
- **Database engine:** Your WordPress database must support InnoDB tables.

If any requirement fails, WordPress automatically deactivates **Passkeys** and displays `Passkeys could not be activated.` in the **Tools** screen. To resolve activation failures, see [Troubleshooting](../../help/troubleshooting.md).

## WordPress login screen behavior

When **Passkeys** is active, it extends the standard WordPress login screen (`/wp-login.php`), including standard login, reauthentication, interim login modals, and Customizer login.

![The WordPress login box with Username or Email Address and Password fields, the Sign in with passkey button between Password and Remember Me, and the Log In button.](../../guides/passkeys-login-button.png)

The login screen follows these rules:

- **Browser detection:** WordPress shows the **Sign in with passkey** button between **Password** and **Remember Me** / **Log In** only in browsers that support passkeys. In unsupported browsers, the button stays hidden.
- **Click-to-start only:** WordPress starts a passkey prompt only after you select **Sign in with passkey**. It never triggers an automatic passkey prompt on page load.
- **Usernameless sign-in with user verification:** You do not need to enter a username or email address before selecting **Sign in with passkey**. Your browser or device requires user verification (such as biometrics, a device PIN, or a security key PIN).
- **Persistent session:** Passkey sign-in always creates a persistent (“remembered”) WordPress session.
- **Quiet cancel and inline errors:** If you cancel the browser or device prompt, the page returns to the login form with no error message. If verification fails, WordPress displays `Passkey sign-in failed. Try again or use your WordPress password.` inside the login box.
- **Password fallback:** Standard WordPress password sign-in and **Lost your password?** account recovery always remain available.
- **Maintenance Mode compatibility:** Passkey sign-in continues to work while **Maintenance Mode** is enabled.
- **Automatic profile unlock:** Signing in with a passkey unlocks passkey management on **Users** > **Profile** for 10 minutes in that browser session.

## Profile management modes

The **Passkeys** section appears on user profile screens in three modes, depending on whose profile you open and whether you confirmed your identity within the past 10 minutes.

### Own profile (locked)

When you open **Users** > **Profile** without confirming your identity or signing in with a passkey in the past 10 minutes, WordPress shows the locked view. It displays `Confirm your identity before you add, rename, or delete a passkey.`, identity confirmation controls, and a read-only table of your registered passkeys without an **Actions** column.

![The Passkeys section on a WordPress user profile in locked state, showing Confirm with a passkey, the Current WordPress password field, Confirm with password, and a read-only table listing two passkeys.](../../guides/passkeys-profile-confirm.png)

### Own profile (unlocked)

After you confirm your identity or sign in with a passkey, **Users** > **Profile** stays unlocked for 10 minutes in your current WordPress session. This view adds the **Add a passkey** enrollment row and enables editable **Label** inputs alongside **Rename** and **Delete** buttons in the **Actions** column.

![The Passkeys section on a WordPress user profile in unlocked state, showing the Add a passkey field, the Add passkey button, and a table with editable Label fields and Rename and Delete buttons for each registered passkey.](../../guides/passkeys-profile-manage.png)

### Another user’s profile (administrator delete-only)

When an administrator (or any user with the `edit_user` capability) opens another user’s profile under **Users** > **All Users**, WordPress shows a read-only table of that account’s passkeys with a **Delete** button only, or `No passkeys are registered.` if that account has none. Administrators do not need to confirm their own identity to delete another user’s passkey, and they cannot add or rename passkeys for another user.

![The Passkeys section on another user’s WordPress profile opened by an administrator, showing a table with a read-only Label column and a Delete button in the Actions column.](../../guides/passkeys-admin-delete.png)

## Profile controls

The following table lists every control, field, and column in the **Passkeys** section across all three profile modes.

| Setting | Default | Values and behavior | Effect |
| --- | --- | --- | --- |
| **Confirm with a passkey** | Shown when locked and at least one passkey is registered | Button on **Users** > **Profile** (locked mode). Opens your browser or device passkey prompt. | Confirms your identity, unlocks passkey management for 10 minutes in the current session, and reloads the profile page. |
| **Current WordPress password** | Empty | Password input on **Users** > **Profile** (locked mode). Accepts your current WordPress password; pressing **Enter** submits the confirmation. | Supplies your WordPress password for identity confirmation and clears the field after submission. |
| **Confirm with password** | Shown when locked | Button on **Users** > **Profile** (locked mode). Verifies the entered password. | Unlocks passkey management for 10 minutes in the current session and reloads the profile page. If verification fails, WordPress displays `Identity confirmation failed. Try again.`. |
| **Add a passkey** | Empty | Optional text input on **Users** > **Profile** (unlocked mode). Accepts up to 100 characters; pressing **Enter** starts enrollment. | Sets the initial label stored with the new passkey. |
| **Add passkey** | Shown when unlocked | Button on **Users** > **Profile** (unlocked mode). Opens your browser or device passkey creation prompt. | Registers the new passkey on your account, displays `Passkey added.`, and reloads the profile page. |
| **Label** | Value entered during enrollment (or empty) | Editable text input (up to 100 characters) on your unlocked profile; read-only text when locked or viewing another user’s profile. Empty labels display visibly as `Unlabelled passkey` in read-only table views and supply accessible labels when unlocked. | Identifies each registered passkey in the table. |
| **Passkey type** | Determined by the authenticator | Read-only column displaying `Device passkey`, `Security key or nearby device`, or `Passkey`. | Shows the category of authenticator used when the passkey was created. |
| **Created** | Registration timestamp | Read-only column formatted using the site date and time format from **Settings** > **General**. | Shows when the passkey was registered. |
| **Last used** | `Never` | Read-only column showing `Never` until you use the passkey to sign in or confirm your identity with **Confirm with a passkey**, then formatted using the site date and time format from **Settings** > **General**. | Shows when the passkey was last used for sign-in or identity confirmation. |
| **Rename** | Shown for each row when unlocked | Button in **Actions** on your unlocked profile. Saves the current value of that row’s **Label** input (trimmed, up to 100 characters). | Updates the passkey’s label in place and displays `Passkey renamed.`. |
| **Delete** | Shown for each row when unlocked or on another user’s profile | Button in **Actions** on your unlocked profile and on another user’s Edit User screen. Opens a browser confirmation dialog before sending the request. | Removes the passkey from the WordPress account, displays `Passkey deleted.`, and reloads the page. Does not delete the passkey from your device or password manager. |

On your own profile, WordPress also displays `If all sign-in methods are lost, use the normal WordPress password reset and account recovery process.` at the end of the **Passkeys** section.

## Domain binding, deactivation, and user deletion

Domain changes, deactivation, and user deletion affect passkeys in these ways:

- **Domain and origin binding:** Passkeys are bound strictly to the hostname and origin of **Site Address (URL)** under **Settings** > **General**. If you change your site’s domain or origin, existing passkeys stop working; users must sign in with their WordPress password and enroll new passkeys for the new address.
- **Deactivating Passkeys:** Deactivating **Passkeys** under **Tools** > **Available Tools** cancels in-progress sign-in and enrollment prompts and hides passkey controls without deleting registered passkeys. Reactivating **Passkeys** restores the registered passkeys.
- **Deleting a WordPress user:** Deleting a WordPress user while **Passkeys** is active permanently deletes all passkeys registered to that user.

## Limits

**Passkeys** has these limits:

- **Single-site WordPress only:** **Passkeys** does not support WordPress Multisite networks.
- **Standard WordPress login only:** **Passkeys** does not support custom frontend login forms from themes or third-party plugins.
- **Single domain and origin:** **Passkeys** does not support mapped domains or cross-subdomain passkey origins.
- **No authenticator allowlist:** You cannot restrict enrollment to specific hardware vendors or authenticator models.
- **No Application Password unlock:** WordPress Application Passwords cannot unlock passkey enrollment, renaming, or self-deletion on a user’s profile.
- **Rate limits:** Sign-in, identity confirmation, and enrollment requests are rate-limited. For exact limits, REST endpoints, and hooks, see [Developer reference](../developer.md).
