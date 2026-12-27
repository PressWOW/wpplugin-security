<?php
/**
 * WordPress integration bootstrap with only Polylang active.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

define( 'PWSEC_TEST_MULTILINGUAL_PROVIDER', 'polylang' );
define(
	'PWSEC_TEST_MULTILINGUAL_ENTRIES',
	array(
		'polylang/polylang.php',
		'polylang-pro/polylang.php',
	)
);

require __DIR__ . '/bootstrap-provider.php';
