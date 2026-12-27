<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\Signal;

use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialDescriptor;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialRpEntity;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialUserEntity;
readonly class AllAcceptedCredentials implements Signal
{
    /**
     * @param PublicKeyCredentialDescriptor[] $allAcceptedCredentials
     */
    public function __construct(public PublicKeyCredentialRpEntity $rp, public PublicKeyCredentialUserEntity $user, public array $allAcceptedCredentials)
    {
    }
}
