---
# docs-prior-knowledge: Knows how to open Tools > Available Tools in WordPress Admin.
# docs-task: See all three PressWOW Security & Privacy features at a glance, learn how feature activation works, and open a feature's reference page.
# docs-goal: Understand how to activate or deactivate individual features under Tools > Available Tools and reach any feature's complete reference.
# docs-scope: Short explanation of the Security & Privacy Features table under Tools > Available Tools (with screenshot), single-site requirement, a summary table of all three features (Maintenance Mode, Passkeys, Secret Preview Link), and deactivation data-retention behavior.
# docs-out-of-scope: Per-feature option tables or step-by-step walkthroughs (link to individual feature pages and Guides).
# docs-screenshot: security-features-tools.png - WordPress 7.2 wp-env (en_US, default light theme, 1280px desktop) at tools.php#pwsec-features with Maintenance Mode, Passkeys, and Secret Preview Link active; cropped to the Security & Privacy Features heading and table.
title: Features
order: 10
seo:
  description: "Overview of all three modular features in PressWOW Security & Privacy under Tools > Available Tools: Maintenance Mode, Passkeys, and Secret Preview Link."
---

PressWOW Security & Privacy includes three modular features for single-site WordPress installations. It does not support WordPress Multisite.

## Feature activation and settings

As an administrator, you control every feature from the **Security & Privacy Features** table under **Tools** > **Available Tools**. On the **Plugins** screen, you can also select **Settings** under **PressWOW Security & Privacy** to jump directly to this table.

![The Security & Privacy Features table under Tools > Available Tools with Maintenance Mode, Passkeys, and Secret Preview Link active; Maintenance Mode shows Deactivate and Settings links, and Passkeys and Secret Preview Link show Deactivate.](./security-features-tools.png)

Each feature activates independently. In a feature’s row, select **Activate** to turn it on or **Deactivate** to turn it off. Deactivating a feature does not delete stored settings or registered passkeys, so reactivating it restores your configuration.

## Shipped features

Only Maintenance Mode has inline settings under **Tools** > **Available Tools**; the other two features appear directly where you use them.

| Feature | What it does | Where to configure or use |
| --- | --- | --- |
| [Maintenance Mode](./maintenance-mode.md) | Returns a temporary maintenance page to anonymous visitors and lets signed-in users and visitors with a bypass link view the site. | Under **Tools** > **Available Tools**, go to the **Maintenance Mode** row and select **Settings**. |
| [Passkeys](./passkeys.md) | Lets users sign in with passkeys alongside standard WordPress passwords. | No Tools settings. Manage passkeys on **Users** > **Profile** and **Users** > **All Users**. |
| [Secret Preview Link](./secret-preview-link.md) | Copies a preview URL for unpublished WordPress content so reviewers can view it without signing in. | No Tools settings. Available in the Gutenberg editor toolbar and WordPress list views. |

For task walkthroughs in WordPress Admin, see [Guides](../../guides/index.md).
