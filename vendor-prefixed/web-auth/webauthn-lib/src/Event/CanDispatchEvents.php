<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\Event;

use PressWOW\Security\Vendor\Psr\EventDispatcher\EventDispatcherInterface;
interface CanDispatchEvents
{
    public function setEventDispatcher(EventDispatcherInterface $eventDispatcher): void;
}
