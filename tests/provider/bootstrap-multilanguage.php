<?php
/**
 * WordPress integration bootstrap with only PressWOW Multi-Language active.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

define( 'PWSEC_TEST_MULTILINGUAL_PROVIDER', 'multilanguage' );
define( 'PWSEC_TEST_MULTILINGUAL_ENTRIES', array( 'presswow-multilanguage/presswow-multilanguage.php' ) );

require __DIR__ . '/bootstrap-provider.php';
