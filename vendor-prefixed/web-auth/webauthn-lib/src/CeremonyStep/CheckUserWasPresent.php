<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\CeremonyStep;

use function PressWOW\Security\Vendor\trigger_deprecation;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorAssertionResponse;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorAttestationResponse;
use PressWOW\Security\Vendor\Webauthn\CredentialRecord;
use PressWOW\Security\Vendor\Webauthn\Exception\AuthenticatorResponseVerificationException;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialCreationOptions;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialRequestOptions;
use PressWOW\Security\Vendor\Webauthn\PublicKeyCredentialSource;
/**
 * Conditional check for user presence.
 *
 * The User Presence (UP) bit MUST be set unless the ceremony explicitly opts out via the
 * Conditional Create flow (e.g. SimpleWebAuthn `useAutoRegister: true`). The opt-out is
 * controlled at runtime by `PublicKeyCredentialCreationOptions::$mediation`, which the
 * options builder sets from the configured policy. The constructor flag remains a static
 * fallback used by `CeremonyStepManagerFactory::conditionalCreateCeremony()`.
 *
 * @see https://github.com/w3c/webauthn/wiki/Explainer:-Conditional-Create
 */
final readonly class CheckUserWasPresent implements CeremonyStep
{
    public function __construct(private bool $requireUserPresence = \true)
    {
    }
    public function process(CredentialRecord $credentialRecord, AuthenticatorAssertionResponse|AuthenticatorAttestationResponse $authenticatorResponse, PublicKeyCredentialRequestOptions|PublicKeyCredentialCreationOptions $publicKeyCredentialOptions, ?string $userHandle, string $host): void
    {
        if ($credentialRecord instanceof PublicKeyCredentialSource) {
            trigger_deprecation('web-auth/webauthn-lib', '5.3', 'Passing a PublicKeyCredentialSource to "%s::process()" is deprecated, pass a CredentialRecord instead.', self::class);
        }
        if (!$this->isUserPresenceRequired($publicKeyCredentialOptions)) {
            return;
        }
        $authData = $authenticatorResponse instanceof AuthenticatorAssertionResponse ? $authenticatorResponse->authenticatorData : $authenticatorResponse->attestationObject->authData;
        $authData->isUserPresent() || throw AuthenticatorResponseVerificationException::create('User was not present');
    }
    private function isUserPresenceRequired(PublicKeyCredentialRequestOptions|PublicKeyCredentialCreationOptions $publicKeyCredentialOptions): bool
    {
        if ($publicKeyCredentialOptions instanceof PublicKeyCredentialCreationOptions && $publicKeyCredentialOptions->mediation === PublicKeyCredentialCreationOptions::MEDIATION_CONDITIONAL) {
            return \false;
        }
        return $this->requireUserPresence;
    }
}
