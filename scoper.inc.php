<?php
/**
 * PHP-Scoper configuration for production dependencies.
 *
 * @package PressWOW\Security
 */

declare( strict_types=1 );

return array(
	'prefix'                  => 'PressWOW\\Security\\Vendor',
	'php-version'             => '8.5',
	'expose-global-constants' => false,
	'expose-global-classes'   => false,
	'expose-global-functions' => false,
	'expose-namespaces'       => array(
		'PressWOW\\Security',
	),
	'patchers'                => array(
		static function ( string $file_path, string $prefix, string $contents ): string {
			if (
				'PublicKeyCredentialEntity.php' === basename( $file_path )
				&& str_contains( $file_path, 'web-auth/webauthn-lib/src/' )
			) {
				$namespace = 'namespace ' . $prefix . '\\Webauthn;';
				$contents  = str_replace(
					$namespace,
					$namespace . "\n\nuse function " . $prefix . '\\trigger_deprecation;',
					$contents
				);
			}
			if (
				'bootstrap85.php' === basename( $file_path )
				&& str_contains( $file_path, 'symfony/polyfill-uuid/' )
			) {
				$contents = (string) preg_replace(
					"/^\\\\define\\('([^']+)',\\s*(.+)\\);$/m",
					"if (!\\defined('$1')) {\n    \\define('$1', $2);\n}",
					$contents
				);
			}
			return $contents;
		},
	),
);
