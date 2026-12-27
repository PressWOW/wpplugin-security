<?php

/*
 * This file is part of the Symfony package.
 *
 * (c) Fabien Potencier <fabien@symfony.com>
 *
 * For the full copyright and license information, please view the LICENSE
 * file that was distributed with this source code.
 */
namespace PressWOW\Security\Vendor\Symfony\Component\DependencyInjection\Loader\Configurator;

use PressWOW\Security\Vendor\Symfony\Component\Cache\Adapter\PhpArrayAdapter;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\CacheWarmer\PropertyInfoCacheWarmer;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\Extractor\ConstructorExtractor;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\Extractor\ReflectionExtractor;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\PropertyAccessExtractorInterface;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\PropertyDescriptionExtractorInterface;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\PropertyInfoCacheExtractor;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\PropertyInfoExtractor;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\PropertyInfoExtractorInterface;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\PropertyInitializableExtractorInterface;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\PropertyListExtractorInterface;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\PropertyNameExtractorInterface;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\PropertyReadInfoExtractorInterface;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\PropertyTypeExtractorInterface;
use PressWOW\Security\Vendor\Symfony\Component\PropertyInfo\PropertyWriteInfoExtractorInterface;
return static function (ContainerConfigurator $container) {
    $container->services()->set('property_info', PropertyInfoExtractor::class)->args([[], [], [], [], []])->alias(PropertyAccessExtractorInterface::class, 'property_info')->alias(PropertyDescriptionExtractorInterface::class, 'property_info')->alias(PropertyInfoExtractorInterface::class, 'property_info')->alias(PropertyTypeExtractorInterface::class, 'property_info')->alias(PropertyListExtractorInterface::class, 'property_info')->alias(PropertyInitializableExtractorInterface::class, 'property_info')->alias(PropertyNameExtractorInterface::class, 'property_info')->set('cache.property_info')->parent('cache.system')->private()->tag('cache.pool')->set('property_info.cache.adapter', PhpArrayAdapter::class)->factory([PhpArrayAdapter::class, 'create'])->args(['%kernel.build_dir%/property_info.php', service('cache.property_info')])->set('property_info.cache', PropertyInfoCacheExtractor::class)->decorate('property_info')->args([service('property_info.cache.inner'), service('property_info.cache.adapter')])->set('property_info.cache_warmer', PropertyInfoCacheWarmer::class)->args([service('property_info.cache.inner'), [], '%kernel.build_dir%/property_info.php', tagged_iterator('property_info.warmup_class_provider')])->tag('kernel.cache_warmer', ['priority' => 100])->set('property_info.reflection_extractor', ReflectionExtractor::class)->tag('property_info.list_extractor', ['priority' => -1000])->tag('property_info.type_extractor', ['priority' => -1002])->tag('property_info.constructor_extractor', ['priority' => -1002])->tag('property_info.access_extractor', ['priority' => -1000])->tag('property_info.initializable_extractor', ['priority' => -1000])->tag('property_info.name_extractor', ['priority' => -1000])->alias(PropertyReadInfoExtractorInterface::class, 'property_info.reflection_extractor')->alias(PropertyWriteInfoExtractorInterface::class, 'property_info.reflection_extractor')->set('property_info.constructor_extractor', ConstructorExtractor::class)->args([[]])->tag('property_info.type_extractor', ['priority' => -999]);
};
