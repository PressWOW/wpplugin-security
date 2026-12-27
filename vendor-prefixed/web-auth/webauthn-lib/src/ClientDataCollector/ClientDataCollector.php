<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\ClientDataCollector;

use PressWOW\Security\Vendor\Webauthn\AuthenticatorResponse;
use PressWOW\Security\Vendor\Webauthn\CollectedClientData;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialOptions;
interface ClientDataCollector
{
    /**
     * @return string[]
     */
    public function supportedTypes(): array;
    public function verifyCollectedClientData(CollectedClientData $collectedClientData, PublicKeyCredentialOptions $publicKeyCredentialOptions, AuthenticatorResponse $authenticatorResponse, string $host): void;
}
