<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\CeremonyStep;

use function PressWOW\Security\Vendor\trigger_deprecation;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorAssertionResponse;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorAttestationResponse;
use PressWOW\Security\Vendor\Webauthn\CredentialRecord;
use PressWOW\Security\Vendor\Webauthn\Exception\InvalidUserHandleException;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialCreationOptions;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialRequestOptions;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialSource;
final class CheckUserHandle implements CeremonyStep
{
    public function process(CredentialRecord $credentialRecord, AuthenticatorAssertionResponse|AuthenticatorAttestationResponse $authenticatorResponse, PublicKeyCredentialRequestOptions|PublicKeyCredentialCreationOptions $publicKeyCredentialOptions, ?string $userHandle, string $host): void
    {
        if ($credentialRecord instanceof PublicKeyCredentialSource) {
            trigger_deprecation('web-auth/webauthn-lib', '5.3', 'Passing a PublicKeyCredentialSource to "%s::process()" is deprecated, pass a CredentialRecord instead.', self::class);
        }
        if (!$authenticatorResponse instanceof AuthenticatorAssertionResponse) {
            return;
        }
        $credentialUserHandle = $credentialRecord->userHandle;
        $responseUserHandle = $authenticatorResponse->userHandle;
        if ($userHandle !== null) {
            // If the user was identified before the authentication ceremony was initiated,
            hash_equals($credentialUserHandle, $userHandle) || throw InvalidUserHandleException::create();
            if ($responseUserHandle !== null && $responseUserHandle !== '') {
                hash_equals($credentialUserHandle, $responseUserHandle) || throw InvalidUserHandleException::create();
            }
        } else {
            $responseUserHandle !== null && $responseUserHandle !== '' && hash_equals($credentialUserHandle, $responseUserHandle) || throw InvalidUserHandleException::create();
        }
    }
}
