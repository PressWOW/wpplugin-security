---
# docs-prior-knowledge: Familiar with WordPress Admin; new to PressWOW Security & Privacy.
# docs-task: Understand what PressWOW Security & Privacy does for a single-site WordPress installation, how its three features fit together, and choose where to go next.
# docs-goal: Know the plugin's capabilities and navigate directly to Guides, Reference, or Help.
# docs-scope: Plain user-first opening summary covering passkey sign-in, maintenance mode, and secret preview links on single-site WordPress installations; concise 3-part workflow overview; and cards routing to Guides, Reference, and Help. Zero database, WebAuthn protocol, option key, or REST internals.
# docs-out-of-scope: Detailed setup steps (Guides), full settings tables or developer contracts (Reference), or links to the draft Getting started page.
title: PressWOW Security & Privacy
seo:
  description: Documentation for PressWOW Security & Privacy, a modular single-site WordPress plugin for passkey sign-in, maintenance mode, and secret preview links.
---

PressWOW Security & Privacy adds passkey sign-in, maintenance mode, and secret preview links to single-site WordPress installations. You activate or deactivate each feature independently under **Tools** > **Available Tools**. PressWOW Security & Privacy does not support WordPress Multisite.

## How PressWOW Security & Privacy works

You manage all three features inside WordPress Admin and Gutenberg:

- **Feature activation:** Under **Tools** > **Available Tools**, you activate **Maintenance Mode**, **Passkeys**, or **Secret Preview Link** individually in the **Security & Privacy Features** table. **Maintenance Mode** has an inline settings panel in that table; **Passkeys** and **Secret Preview Link** need no separate tool settings.
- **Passkey sign-in:** When **Passkeys** is active, signed-in users add, rename, and delete passkeys under **Users** > **Profile**, and sign in on the WordPress login screen with **Sign in with passkey**. Standard WordPress password login and password recovery remain available, and administrators can delete a lost passkey from another user's profile.
- **Site and preview access:** When **Maintenance Mode** is active and enabled, anonymous visitors see your maintenance message. Signed-in editors keep access, and bypass links, passkey sign-in, and secret preview links copied while maintenance mode is enabled continue to work. When **Secret Preview Link** is active, editors copy preview links for unpublished content from the Gutenberg toolbar or the WordPress list screens so reviewers can view drafts without signing in.

## Explore the documentation

::::cards
:::card {"title": "Guides", "href": "./guides/index.md"}
Step-by-step walkthroughs to set up passkeys, put your site in maintenance mode, and share secret preview links.
:::
:::card {"title": "Reference", "href": "./reference/index.md"}
Complete settings tables, behavior rules, limits, and developer interfaces for every feature.
:::
:::card {"title": "Help", "href": "./help/index.md"}
Troubleshooting answers for common sign-in, maintenance, and preview link issues, plus the MIT License.
:::
::::
