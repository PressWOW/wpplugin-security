<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\Denormalizer;

use PressWOW\Security\Vendor\CBOR\Decoder;
use PressWOW\Security\Vendor\CBOR\Normalizable;
use PressWOW\Security\Vendor\Symfony\Component\Serializer\Normalizer\DenormalizerAwareInterface;
use PressWOW\Security\Vendor\Symfony\Component\Serializer\Normalizer\DenormalizerAwareTrait;
use PressWOW\Security\Vendor\Symfony\Component\Serializer\Normalizer\DenormalizerInterface;
use PressWOW\Security\Vendor\Webauthn\AttestationStatement\AttestationObject;
use PressWOW\Security\Vendor\Webauthn\AttestationStatement\AttestationStatement;
use PressWOW\Security\Vendor\Webauthn\AuthenticatorData;
use PressWOW\Security\Vendor\Webauthn\Exception\InvalidDataException;
use PressWOW\Security\Vendor\Webauthn\StringStream;
final class AttestationObjectDenormalizer implements DenormalizerInterface, DenormalizerAwareInterface
{
    use DenormalizerAwareTrait;
    /**
     * @throws InvalidDataException
     */
    public function denormalize(mixed $data, string $type, ?string $format = null, array $context = []): mixed
    {
        /** @var string $data */
        $stream = new StringStream($data);
        $parsed = Decoder::create()->decode($stream);
        $parsed instanceof Normalizable || throw InvalidDataException::create($parsed, 'Invalid attestation object. Unexpected object.');
        /** @var array<string, mixed> $attestationObject */
        $attestationObject = $parsed->normalize();
        $stream->isEOF() || throw InvalidDataException::create(null, 'Invalid attestation object. Presence of extra bytes.');
        $stream->close();
        $authData = $attestationObject['authData'] ?? throw InvalidDataException::create($attestationObject, 'Invalid attestation object. Missing "authData" field.');
        return AttestationObject::create($data, $this->denormalizer->denormalize($attestationObject, AttestationStatement::class, $format, $context), $this->denormalizer->denormalize($authData, AuthenticatorData::class, $format, $context));
    }
    public function supportsDenormalization(mixed $data, string $type, ?string $format = null, array $context = []): bool
    {
        return $type === AttestationObject::class;
    }
    /**
     * @return array<class-string, bool>
     */
    public function getSupportedTypes(?string $format): array
    {
        return [AttestationObject::class => \true];
    }
}
