<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\MetadataService\Service;

use function array_key_exists;
use PressWOW\Security\Vendor\Psr\EventDispatcher\EventDispatcherInterface;
use PressWOW\Security\Vendor\Symfony\Component\Serializer\Encoder\JsonEncoder;
use PressWOW\Security\Vendor\Symfony\Component\Serializer\SerializerInterface;
use PressWOW\Security\Vendor\Webauthn\AttestationStatement\AttestationStatementSupportManager;
use PressWOW\Security\Vendor\Webauthn\Denormalizer\WebauthnSerializerFactory;
use PressWOW\Security\Vendor\Webauthn\Event\CanDispatchEvents;
use PressWOW\Security\Vendor\Webauthn\Event\MetadataStatementFound;
use PressWOW\Security\Vendor\Webauthn\Event\NullEventDispatcher;
use PressWOW\Security\Vendor\Webauthn\Exception\MissingMetadataStatementException;
use PressWOW\Security\Vendor\Webauthn\MetadataService\Statement\MetadataStatement;
final class JsonMetadataService implements MetadataService, CanDispatchEvents
{
    /**
     * @var MetadataStatement[]
     */
    private array $statements = [];
    private EventDispatcherInterface $dispatcher;
    private readonly SerializerInterface $serializer;
    /**
     * @param string[] $statements
     */
    public function __construct(array $statements, ?SerializerInterface $serializer = null)
    {
        $this->dispatcher = new NullEventDispatcher();
        $this->serializer = $serializer ?? new WebauthnSerializerFactory(AttestationStatementSupportManager::create())->create();
        foreach ($statements as $statement) {
            $this->addStatement($statement);
        }
    }
    public function setEventDispatcher(EventDispatcherInterface $eventDispatcher): void
    {
        $this->dispatcher = $eventDispatcher;
    }
    public function list(): iterable
    {
        yield from array_keys($this->statements);
    }
    public function has(string $aaguid): bool
    {
        return array_key_exists($aaguid, $this->statements);
    }
    public function get(string $aaguid): MetadataStatement
    {
        array_key_exists($aaguid, $this->statements) || throw MissingMetadataStatementException::create($aaguid);
        $mds = $this->statements[$aaguid];
        $this->dispatcher->dispatch(MetadataStatementFound::create($mds));
        return $mds;
    }
    private function addStatement(string $statement): void
    {
        $mds = $this->serializer->deserialize($statement, MetadataStatement::class, JsonEncoder::FORMAT);
        if ($mds->aaguid === null) {
            return;
        }
        $this->statements[$mds->aaguid] = $mds;
    }
}
