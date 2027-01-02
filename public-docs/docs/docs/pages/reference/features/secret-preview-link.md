---
# docs-prior-knowledge: Knows how to open Tools > Available Tools and edit content in WordPress Admin.
# docs-task: Look up every UI entry point, eligibility rule, capability check, response behavior, revocation rule, and limit of Secret Preview Link.
# docs-goal: Predict where Copy secret preview link and Copy Secret Preview Link appear, who can generate links, what visitors see, and how to revoke links.
# docs-scope: Activation under Tools > Available Tools; confirmation that Secret Preview Link has no settings under Tools; complete 4-column UI controls and behavior table covering Gutenberg toolbar (Copy secret preview link, snackbar notices, Open link, unsaved post guard) and WordPress 7.2 DataViews list views (Copy Secret Preview Link, viewable REST post types, single-item only, trash/auto-draft exclusion, clipboard fallback); capability rules (edit_posts plus per-post edit_post); supported statuses and password-protected post behavior; noindex/no-cache and canonical suppression; automatic Maintenance Mode bypass; non-expiring token and revocation rules; and limits.
# docs-out-of-scope: Step-by-step walkthrough (link to Share unpublished content with secret preview links), or REST route, Abilities schema, token hash derivation, and PHP filter code (link to Developer reference).
# docs-screenshot: ../../guides/secret-preview-editor-toolbar.png | WordPress 7.2 wp-env (en_US, default light theme, 1280px desktop) in Gutenberg editing draft page Quarterly product update with Secret Preview Link active; shows the Copy secret preview link icon button next to Publish and the bottom snackbar reading Preview link copied to clipboard. with Open link.
# docs-screenshot: ../../guides/secret-preview-dataviews-action.png | WordPress 7.2 wp-env (en_US, default light theme, 1280px desktop) in Appearance > Editor > Pages DataViews list with the row actions menu open on draft page Quarterly product update showing Copy Secret Preview Link highlighted.
title: Secret Preview Link
order: 30
seo:
  description: Complete reference for Secret Preview Link in PressWOW Security & Privacy, including Gutenberg and DataViews controls, capability checks, headers, revocation, and limits.
---

**Secret Preview Link** generates a tokenized preview URL for any saved post, page, or custom post type so reviewers can read unpublished content without a WordPress account.

For a step-by-step walkthrough, see [Share unpublished content with secret preview links](../../guides/share-secret-preview-links.md). For the REST route, WordPress Abilities API schema, token derivation, and query-argument filter, see [Developer reference](../developer.md).

## Activation and permissions

Administrators with the `manage_options` capability activate or deactivate **Secret Preview Link** under **Tools** > **Available Tools** in the **Security & Privacy Features** table. On the **Plugins** screen, under **PressWOW Security & Privacy**, you can also select **Settings** to open this table directly.

**Secret Preview Link** has no feature-level settings under **Tools** > **Available Tools**. After you activate the feature, WordPress adds its preview-link controls to Gutenberg and DataViews list views automatically.

Generating and opening secret preview links follow these permission rules:

- **Generating links:** You need a signed-in WordPress account with the `edit_posts` capability and permission to edit that specific item (`edit_post`). In DataViews list views, WordPress registers **Copy Secret Preview Link** only for post types where your role can edit items of that type.
- **Viewing preview links:** Anyone who has a valid preview URL can view the post without signing in to WordPress, unless the post also requires a post password.

## WordPress Admin controls and entry points

**Secret Preview Link** provides two ways to copy a preview URL in WordPress Admin: a toolbar button in Gutenberg and a row action in WordPress 7.2 DataViews list views.

![The Gutenberg editor for draft page Quarterly product update with the Copy secret preview link icon button focused in the top toolbar next to the Settings sidebar toggle and Publish button, and a notice at the bottom showing Preview link copied to clipboard. with an Open link action.](../../guides/secret-preview-editor-toolbar.png)

![A WordPress DataViews list view showing Privacy Policy, Quarterly product update, and Sample Page, with the row actions menu open for Quarterly product update and Copy Secret Preview Link highlighted at the bottom of the menu.](../../guides/secret-preview-dataviews-action.png)

Both entry points generate the same preview URL for a saved post and display status notices in WordPress Admin.

| Setting | Default | Values and behavior | Effect |
| --- | --- | --- | --- |
| **Copy secret preview link** (Gutenberg top toolbar) | Shown in Gutenberg while active | Link icon button with tooltip placed in the editor top toolbar next to the **Settings** sidebar toggle (to the left of **Publish** or **Save**). Works on any saved post, page, or custom post type. Selecting the button on an unsaved draft displays the error notice `Save the post first to generate a preview link.`. | Requests the preview URL, copies it to the clipboard, and shows the notice `Preview link copied to clipboard.` with an **Open link** button. If link generation fails, WordPress displays `Could not generate preview link.`. If clipboard access fails, WordPress displays `Could not copy link to clipboard.`. |
| **Copy Secret Preview Link** (WordPress 7.2 DataViews list views) | Shown in DataViews row menus while active | Single-item row action (no bulk action) in DataViews list views such as **Appearance** > **Editor** > **Pages**. Appears only for viewable, REST-exposed post types that you can edit. Hidden for trashed items and unsaved auto-drafts. | Fetches the preview URL, copies it to the clipboard (or opens it in a new browser tab if clipboard access is unavailable), and shows the notice `Preview link copied to clipboard.`. If link generation fails, WordPress displays `Could not generate preview link.`. |

## Preview URL behavior

Generated preview URLs use query parameters on your site’s home URL (for example, `https://example.com/?p=123&access=<preview-token>`). When a visitor opens a secret preview link, WordPress applies these rules:

- **Supported post statuses:** Any saved post, page, or custom post type opens with a valid link regardless of status, including `draft`, `pending`, scheduled (`future`), `private`, and `publish`. Opening a preview link does not change the post’s stored status.
- **Password-protected posts:** If a post has a WordPress password, visitors still see the standard WordPress password prompt and must enter the post password to view the content.
- **Search engines, caching, and redirects:** Valid preview requests return HTTP `200`, send no-cache headers and `X-Robots-Tag: noindex, nofollow` so caches and search engines do not cache or index previewed drafts, and suppress WordPress canonical redirects so the preview URL stays intact.
- **Invalid or missing tokens:** If the token is missing or does not match the post, WordPress leaves the request unchanged, so unpublished content returns its normal `404` response.
- **Maintenance Mode integration:** When **Maintenance Mode** is active and enabled, generated preview links automatically include the configured **Bypass Parameter** (for example, `https://example.com/?p=123&access=<preview-token>&bypass`). Reviewers using that link can view unpublished content during maintenance without signing in. For details about bypass settings, see [Maintenance Mode](./maintenance-mode.md).

## Token lifetime and revocation

Secret preview links do not expire automatically. Generating a link for the same post returns the same token as long as your site’s WordPress security keys and salts remain unchanged. Anyone with the URL can view the post while **Secret Preview Link** is active.

To revoke access to preview links, use one of these methods:

- **Deactivate the feature:** Under **Tools** > **Available Tools**, select **Deactivate** in the **Secret Preview Link** row. Every secret preview link stops working immediately site-wide. If you reactivate the feature later, previously generated links work again unless you permanently deleted the post or rotated your site’s security keys and salts.
- **Permanently delete the post:** Permanently deleting a post (or emptying it from **Trash**) invalidates its preview link. Moving a post to **Trash** hides **Copy Secret Preview Link** in DataViews, but an already-shared preview link still opens the trashed post until you delete it permanently.
- **Set a post password:** Adding a WordPress password to the post requires anyone with the preview link to enter that password before reading the content.
- **Rotate security keys:** Replacing the WordPress security keys and salts in `wp-config.php` invalidates all previously generated preview links across the site and signs out all active WordPress sessions.

## Limits

**Secret Preview Link** has these limits:

- **Single-site WordPress only:** PressWOW Security & Privacy does not support WordPress Multisite installations.
- **No expiration or view limits:** Preview links do not expire after a set date, duration, or number of visits.
- **No individual revoke control:** WordPress provides no button to invalidate a single post’s preview link without deactivating the feature, permanently deleting the post, password-protecting the post, or rotating the site’s WordPress security keys and salts.
- **DataViews scope:** **Copy Secret Preview Link** is available only in WordPress 7.2 DataViews list views for viewable, REST-exposed post types that you can edit, excludes trashed items and unsaved auto-drafts, and does not support bulk actions.
- **No feature-level settings:** **Secret Preview Link** has no configuration panel under **Tools** > **Available Tools**.
