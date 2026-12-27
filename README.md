# PressWOW Security & Privacy

Modular single-site WordPress security and site-access plugin providing passkey authentication, maintenance mode, and tokenized secret preview links on WordPress 7.2+ and PHP 8.5+.

## Purpose

- Adds WebAuthn passkey enrollment, profile management, and login while keeping WordPress password login and recovery intact, using dependencies isolated under `PressWOW\Security\Vendor`.
- Provides Maintenance Mode (HTTP 503 with bypass and multilingual support) and deterministic Secret Preview Links through **Tools > Available Tools**, REST routes, and WordPress Abilities.
- Receives authenticated updates from PressWOW Console via `PW_CONSOLE_USER` and `PW_CONSOLE_LICENSE`.

Licensed under the [MIT License](LICENSE.md).
