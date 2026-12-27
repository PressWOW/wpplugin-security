<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\CeremonyStep;

use function PressWOW\Security\Vendor\trigger_deprecation;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorAssertionResponse;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorAttestationResponse;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorSelectionCriteria;
use PressWOW\Security\Vendor\Webauthn\CredentialRecord;
use PressWOW\Security\Vendor\Webauthn\Exception\AuthenticatorResponseVerificationException;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialCreationOptions;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialRequestOptions;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialSource;
final readonly class CheckUserVerification implements CeremonyStep
{
    public function __construct(private bool $requireUserVerification = \true)
    {
    }
    public function process(CredentialRecord $credentialRecord, AuthenticatorAssertionResponse|AuthenticatorAttestationResponse $authenticatorResponse, PublicKeyCredentialRequestOptions|PublicKeyCredentialCreationOptions $publicKeyCredentialOptions, ?string $userHandle, string $host): void
    {
        if ($credentialRecord instanceof PublicKeyCredentialSource) {
            trigger_deprecation('web-auth/webauthn-lib', '5.3', 'Passing a PublicKeyCredentialSource to "%s::process()" is deprecated, pass a CredentialRecord instead.', self::class);
        }
        if (!$this->isUserVerificationRequired($publicKeyCredentialOptions)) {
            return;
        }
        $userVerification = $publicKeyCredentialOptions instanceof PublicKeyCredentialRequestOptions ? $publicKeyCredentialOptions->userVerification : $publicKeyCredentialOptions->authenticatorSelection?->userVerification;
        if ($userVerification !== AuthenticatorSelectionCriteria::USER_VERIFICATION_REQUIREMENT_REQUIRED) {
            return;
        }
        $authData = $authenticatorResponse instanceof AuthenticatorAssertionResponse ? $authenticatorResponse->authenticatorData : $authenticatorResponse->attestationObject->authData;
        $authData->isUserVerified() || throw AuthenticatorResponseVerificationException::create('User authentication required.');
    }
    private function isUserVerificationRequired(PublicKeyCredentialRequestOptions|PublicKeyCredentialCreationOptions $publicKeyCredentialOptions): bool
    {
        if (!$this->requireUserVerification) {
            return \false;
        }
        if ($publicKeyCredentialOptions instanceof PublicKeyCredentialCreationOptions && $publicKeyCredentialOptions->mediation === PublicKeyCredentialCreationOptions::MEDIATION_CONDITIONAL) {
            return \false;
        }
        return \true;
    }
}
