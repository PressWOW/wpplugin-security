---
# docs-prior-knowledge: Any reader checking legal terms.
# docs-task: Verify the software license and third-party notices for PressWOW Security & Privacy.
# docs-goal: Confirm that PressWOW Security & Privacy uses the MIT License and see that WordPress Core and third-party dependencies keep their own licenses.
# docs-scope: License summary, scope, verbatim MIT License text, and third-party software notices.
# docs-out-of-scope: Legal advice or contributor workflow guides.
title: License
order: 30
seo:
  description: MIT License for PressWOW Security & Privacy, copyright notice, scope, and third-party software notices.
feed: false
---

PressWOW Security & Privacy is open-source software released under the MIT License. The canonical text is in the [`LICENSE.md` file on GitHub](https://github.com/PressWOW/wpplugin-security/blob/main/LICENSE.md).

## What the license covers

The MIT License applies to PressWOW Security & Privacy as follows:

- PressWOW Security & Privacy source code, assets, and documentation are licensed under the MIT License. You can use, copy, modify, merge, publish, distribute, sublicense, and sell copies as long as you keep the copyright and permission notice.
- Sites, content, and data you create with PressWOW Security & Privacy are yours. The MIT License does not apply to your WordPress content or media.
- The MIT License does not grant trademark rights to the PressWOW or EVERYWOW names or logos.

## MIT License

> MIT License
>
> Copyright (c) 2026 Stefanie Hetjens
>
> Permission is hereby granted, free of charge, to any person obtaining a copy
> of this software and associated documentation files (the "Software"), to deal
> in the Software without restriction, including without limitation the rights
> to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
> copies of the Software, and to permit persons to whom the Software is
> furnished to do so, subject to the following conditions:
>
> The above copyright notice and this permission notice shall be included in all
> copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
> IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
> FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
> AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
> LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
> OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.

## Third-party software

PressWOW Security & Privacy bundles or runs alongside the following third-party software, each under its own license:

- **Scoped runtime PHP packages:** PressWOW Security & Privacy bundles scoped runtime PHP libraries under `vendor-prefixed/`, including `web-auth/webauthn-lib`, `web-auth/cose-lib`, `symfony/polyfill-intl-idn`, and their transitive dependencies. Every package listed in `vendor-prefixed/composer/installed.json` is licensed under the MIT License.
- **WordPress Core:** WordPress Core runs separately and remains under its own license, including GPL-2.0-or-later.
- **Development dependencies:** PHP and JavaScript development dependencies remain under their own licenses as listed in `composer.json` and `package.json` in the public repository.
- **Documentation theme font:** The shared PressWOW documentation theme includes the Instrument Sans font under the SIL Open Font License 1.1 (`OFL.txt`).
