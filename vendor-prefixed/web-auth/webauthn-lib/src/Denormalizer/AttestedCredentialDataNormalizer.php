<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\Denormalizer;

use function assert;
use PressWOW\Security\Vendor\Symfony\Component\Serializer\Normalizer\NormalizerAwareInterface;
use PressWOW\Security\Vendor\Symfony\Component\Serializer\Normalizer\NormalizerAwareTrait;
use PressWOW\Security\Vendor\Symfony\Component\Serializer\Normalizer\NormalizerInterface;
use PressWOW\Security\Vendor\Webauthn\AttestedCredentialData;
final class AttestedCredentialDataNormalizer implements NormalizerInterface, NormalizerAwareInterface
{
    use NormalizerAwareTrait;
    /**
     * @return array<string, mixed>
     */
    public function normalize(mixed $data, ?string $format = null, array $context = []): array
    {
        assert($data instanceof AttestedCredentialData);
        $result = ['aaguid' => $this->normalizer->normalize($data->aaguid, $format, $context), 'credentialId' => base64_encode($data->credentialId)];
        if ($data->credentialPublicKey !== null) {
            $result['credentialPublicKey'] = base64_encode($data->credentialPublicKey);
        }
        return $result;
    }
    public function supportsNormalization(mixed $data, ?string $format = null, array $context = []): bool
    {
        return $data instanceof AttestedCredentialData;
    }
    public function getSupportedTypes(?string $format): array
    {
        return [AttestedCredentialData::class => \true];
    }
}
