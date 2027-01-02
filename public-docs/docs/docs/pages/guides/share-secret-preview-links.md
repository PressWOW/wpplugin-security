---
# docs-prior-knowledge: Knows how to open Tools > Available Tools and edit posts or pages in Gutenberg.
# docs-task: Activate Secret Preview Link, copy a preview link from Gutenberg or the WordPress list view, verify that a reviewer can view the unpublished content without signing in, and revoke access when the review ends.
# docs-goal: Share unpublished drafts, pending, scheduled, or private content safely with non-logged-in reviewers and know how to revoke preview links.
# docs-scope: Activating Secret Preview Link under Tools > Available Tools; copying a preview link from the Gutenberg top toolbar (Copy secret preview link icon button and snackbar Open link action) and from WordPress list views (Copy Secret Preview Link); confirming the preview in a private browser window (noindex, password-protected posts keep password gate, automatic maintenance mode bypass); and revoking preview access (deactivating Secret Preview Link, permanently deleting the post, adding a post password, or rotating WordPress salts). Zero REST route, token hash formula, or filter details.
# docs-out-of-scope: Exhaustive capability, eligibility, or header specifications (link to Secret Preview Link reference), or REST, Abilities, and filter APIs (link to Developer reference).
# docs-screenshot: secret-preview-editor-toolbar.png | Gutenberg editor for saved draft page Quarterly product update with Secret Preview Link active; 1280px desktop, en_US light theme; showing the Copy secret preview link icon button focused next to the Settings sidebar toggle (left of Publish) in the top toolbar and the Preview link copied to clipboard. snackbar with Open link at the bottom.
# docs-screenshot: secret-preview-dataviews-action.png | WordPress 7.2 Pages DataViews list screen with Secret Preview Link active; 1280px desktop, en_US light theme; cropped to the page rows and open Actions menu for draft page Quarterly product update showing Copy Secret Preview Link highlighted at the bottom.
title: Share unpublished content with secret preview links
order: 30
seo:
  description: Copy and share secret preview links for unpublished WordPress drafts, scheduled posts, and private pages in PressWOW Security & Privacy, and revoke access when done.
---

Secret Preview Link lets you share unpublished WordPress posts and pages with reviewers who do not have a WordPress account. Anyone with the link can view that specific draft, pending, scheduled, or private item without signing in.

## Prerequisites

Before you share a secret preview link, make sure you meet these prerequisites:

- A single-site installation of WordPress 7.2 or later with PressWOW Security & Privacy active.
- A WordPress account that can edit the post or page you want to share.

## Activate Secret Preview Link

Activate the feature in WordPress Admin before copying preview links.

1. In WordPress Admin, select **Tools** > **Available Tools**.
2. In the **Security & Privacy Features** table, find **Secret Preview Link** and select **Activate**.

WordPress reloads the screen and shows **Deactivate** under **Secret Preview Link**. The feature needs no additional settings.

## Copy a secret preview link from Gutenberg

You can copy a preview link for any saved draft, pending, scheduled, private, or published post or page directly from the Gutenberg top toolbar.

1. Open the post or page in Gutenberg.
2. Optional: If the post or page is unsaved, select **Save draft**. Selecting the preview link button before saving displays `Save the post first to generate a preview link.`.
3. In the Gutenberg top toolbar, next to the **Settings** sidebar toggle (to the left of **Publish** or **Save**), select **Copy secret preview link** (the link icon).

WordPress copies a preview URL (such as `https://example.com/?p=42&access=<preview-token>`) to your clipboard and displays `Preview link copied to clipboard.` with an **Open link** action.

![Gutenberg editor for a saved draft page titled Quarterly product update, showing the Copy secret preview link icon button focused next to the Settings sidebar toggle and left of the Publish button in the top toolbar, and the Preview link copied to clipboard. notification with an Open link action at the bottom.](./secret-preview-editor-toolbar.png)

## Copy a secret preview link from WordPress list views

You can also copy a preview link from WordPress 7.2 list views without opening the editor. The action appears for saved posts and pages that are not in the Trash.

1. Open a WordPress list screen that supports item actions, such as **Appearance** > **Editor** > **Pages**.
2. On the row for the post or page you want to share, open the **Actions** menu.
3. Select **Copy Secret Preview Link**.

WordPress copies the preview URL to your clipboard (or opens it in a new browser tab if clipboard access is unavailable) and displays `Preview link copied to clipboard.`.

![WordPress Pages list view showing the open Actions menu for the draft page Quarterly product update with Copy Secret Preview Link highlighted at the bottom of the menu.](./secret-preview-dataviews-action.png)

## Confirm what reviewers see in a private browser window

Test the copied link in a window where you are not signed in to WordPress before sending it to reviewers.

1. Open a fresh private browser window.
2. Paste the copied preview URL into the address bar and press **Enter**.
3. Confirm that the unpublished post or page loads without asking you to sign in to WordPress.

When reviewers open a secret preview link, WordPress applies these behaviors:

- **Search engines:** WordPress instructs search engines not to index or follow preview pages and tells browsers and caches not to store them.
- **Password-protected content:** If the post or page uses WordPress password protection, reviewers must still enter the post password before viewing the content.
- **Maintenance Mode:** When you enable **Maintenance Mode** before copying the preview link, the link bypasses maintenance mode automatically so reviewers can view the draft without a separate bypass link.

## Revoke preview access when review ends

Secret preview links do not expire automatically. Anyone who has the URL can view that post or page while **Secret Preview Link** is active.

When review ends, use one of these options to stop access:

- **Feature deactivation:** Under **Tools** > **Available Tools**, select **Deactivate** next to **Secret Preview Link**. All secret preview links across your site stop working immediately.
- **Permanent deletion:** Move the post or page to the Trash and delete it permanently. Moving an item to the Trash hides **Copy Secret Preview Link** in list views, but an existing preview link stops working only after you delete the item permanently.
- **Post password:** In the editor’s **Status** settings, add a post password (or replace the existing password) so visitors cannot read the content without the new password.
- **Security keys and salts:** Ask a site administrator to replace the security keys and salts in `wp-config.php`. Rotating these values invalidates every existing secret preview link on the site and signs out all active WordPress sessions.

## Next steps

Use these pages for full capability rules or help when a preview link does not load as expected:

- Read about every UI control, eligibility rule, and limit in the [Secret Preview Link reference](../reference/features/secret-preview-link.md).
- Diagnose preview links that return a `404` page or ask for a password in [Troubleshooting](../help/troubleshooting.md).
