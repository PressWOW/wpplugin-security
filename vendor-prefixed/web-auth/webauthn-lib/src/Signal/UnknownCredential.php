<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\Signal;

use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialDescriptor;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialRpEntity;
readonly class UnknownCredential implements Signal
{
    public function __construct(public PublicKeyCredentialRpEntity $rp, public PublicKeyCredentialDescriptor $credential)
    {
    }
}
