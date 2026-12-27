<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */
namespace PressWOW\Security\Vendor\Symfony\Component\Uid;

if (interface_exists(\PressWOW\Security\Vendor\Ds\Key::class)) {
    /**
     * @internal
     */
    interface HashableInterface extends \PressWOW\Security\Vendor\Ds\Key
    {
        public function equals(mixed $other): bool;
        public function hash(): string;
    }
} elseif (interface_exists(\Ds\Hashable::class)) {
    /**
     * @internal
     */
    interface HashableInterface extends \Ds\Hashable
    {
        public function hash(): string;
    }
} else {
    /**
     * @internal
     */
    interface HashableInterface
    {
        public function equals(mixed $other): bool;
        public function hash(): string;
    }
}
