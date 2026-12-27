<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\Event;

use PressWOW\Security\Vendor\Psr\EventDispatcher\EventDispatcherInterface;
final class NullEventDispatcher implements EventDispatcherInterface
{
    public function dispatch(object $event): object
    {
        return $event;
    }
}
