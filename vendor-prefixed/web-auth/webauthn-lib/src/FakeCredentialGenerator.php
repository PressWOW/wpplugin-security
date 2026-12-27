<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn;

use PressWOW\Security\Vendor\Symfony\Component\HttpFoundation\Request;
interface FakeCredentialGenerator
{
    /**
     * @return PublicKeyCredentialDescriptor[]
     */
    public function generate(Request $request, string $username): array;
}
