# PressWOW Security & Privacy

Adds passkey sign-in, maintenance mode, and secret preview links for single-site WordPress installations.

PressWOW Security & Privacy includes three modular features that you activate and manage under **Tools** > **Available Tools** in WordPress Admin.

- [Documentation](https://plugins.presswow.com/docs/security/)
- [Guides](https://plugins.presswow.com/docs/security/guides/)
- [Reference](https://plugins.presswow.com/docs/security/reference/)
- [Source](https://github.com/PressWOW/wpplugin-security)

## Requirements

PressWOW Security & Privacy requires the following environment:

- WordPress 7.2 or later
- PHP 8.5 or later
- Single-site WordPress installation (the plugin does not support WordPress Multisite)

The **Passkeys** feature also requires HTTPS (or `localhost`, `127.0.0.1`, or `[::1]` for local testing), the PHP `mbstring` and `openssl` extensions, and InnoDB database tables.

## Features

Under **Tools** > **Available Tools**, activate only the features your site needs:

- **Maintenance Mode**: Show anonymous visitors a custom `503` maintenance message with a `Retry-After` delay while signed-in users keep working. Configure an optional bypass URL parameter and manage access from the WordPress admin bar.
- **Passkeys**: Let users register, manage, and sign in with passkeys on the WordPress login screen, and keep standard password login and recovery available.
- **Secret Preview Link**: Copy a shareable preview link from the Gutenberg toolbar or WordPress list views so reviewers can view unpublished content without signing in.

PressWOW Security & Privacy also registers abilities through the WordPress Abilities API and supports optional authenticated updates through PressWOW Console.

## Documentation

Read the full online documentation at [PressWOW Security & Privacy Docs](https://plugins.presswow.com/docs/security/):

- [Guides](https://plugins.presswow.com/docs/security/guides/): Task walkthroughs for setting up passkeys, enabling maintenance mode, and sharing unpublished content with secret preview links.
- [Features reference](https://plugins.presswow.com/docs/security/reference/features/): Settings, defaults, UI controls, and limits for all three features.
- [Developer reference](https://plugins.presswow.com/docs/security/reference/developer/): WordPress Abilities API schemas, REST API endpoints, PHP hooks, `wp-config.php` constants, and storage details.
- [Troubleshooting](https://plugins.presswow.com/docs/security/help/troubleshooting/): Causes and fixes for passkey activation errors, login and profile issues, maintenance mode visibility, secret preview links, and Multisite checks.

## License

PressWOW Security & Privacy uses the [MIT License](LICENSE.md). You can also read the license on the [PressWOW Security & Privacy license page](https://plugins.presswow.com/docs/security/help/license/).
