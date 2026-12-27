<?php

declare (strict_types=1);
namespace PressWOW\Security\Vendor\Webauthn\AuthenticationExtensions;

final class UvmInputExtension extends AuthenticationExtension
{
    public static function enable(): AuthenticationExtension
    {
        return self::create('uvm', \true);
    }
    public static function disable(): AuthenticationExtension
    {
        return self::create('uvm', \false);
    }
}
