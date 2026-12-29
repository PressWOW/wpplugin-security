<?php
/**
 * Scoped production dependency tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PHPUnit\Framework\TestCase;

final class ScopedDependenciesTest extends TestCase {

	private static ?object $scoped_loader = null;

	public function test_scoped_loader_isolates_dependencies_and_excludes_legacy_updaters(): void {
		self::assertFalse( class_exists( 'Webauthn\\PublicKeyCredential', false ) );

		$loader = self::load_scoped_dependencies();

		self::assertInstanceOf( 'PressWOW\\Security\\Vendor\\Composer\\Autoload\\ClassLoader', $loader );
		self::assertNotInstanceOf( 'Composer\\Autoload\\ClassLoader', $loader );
		self::assertTrue( $loader->isClassMapAuthoritative() );
		self::assertTrue( class_exists( 'ComposerAutoloaderInitPressWOWSecurityScoped', false ) );
		self::assertTrue( class_exists( 'PressWOW\\Security\\Vendor\\Webauthn\\PublicKeyCredential' ) );
		self::assertFalse( class_exists( 'Webauthn\\PublicKeyCredential', false ) );
		self::assertFileDoesNotExist( PWSEC_PATH . 'vendor-prefixed/scoper-autoload.php' );

		self::assertTrue( \PressWOW\Security\Vendor\Composer\InstalledVersions::isInstalled( 'web-auth/webauthn-lib' ) );
		self::assertFalse( \PressWOW\Security\Vendor\Composer\InstalledVersions::isInstalled( 'yahnis-elsts/plugin-update-checker' ) );
		self::assertFalse( class_exists( 'PressWOW\\Security\\Vendor\\Parsedown' ) );
		self::assertFalse( class_exists( 'PressWOW\\Security\\Vendor\\PucReadmeParser' ) );

		$classmap = require PWSEC_PATH . 'vendor-prefixed/composer/autoload_classmap.php';
		self::assertArrayHasKey( 'PressWOW\\Security\\Vendor\\Composer\\InstalledVersions', $classmap );
		self::assertArrayNotHasKey( 'Composer\\InstalledVersions', $classmap );
		foreach ( array_keys( $classmap ) as $class ) {
			self::assertFalse( str_starts_with( $class, 'Composer\\' ), $class );
		}
	}

	public function test_scoped_manifest_matches_committed_files(): void {
		$root          = PWSEC_PATH . 'vendor-prefixed/';
		$manifest_file = $root . 'scoped-manifest.sha256';
		self::assertFileExists( $manifest_file );

		$expected = array();
		foreach ( file( $manifest_file, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES ) ?: array() as $line ) {
			$parts = explode( '  ', $line, 2 );
			self::assertCount( 2, $parts, 'Invalid scoped manifest line: ' . $line );
			$expected[ $parts[1] ] = $parts[0];
		}

		$files  = new RecursiveIteratorIterator( new RecursiveDirectoryIterator( $root, FilesystemIterator::SKIP_DOTS ) );
		$actual = array();
		foreach ( $files as $file ) {
			if ( ! $file->isFile() || $file->getPathname() === $manifest_file ) {
				continue;
			}
			$actual[ substr( $file->getPathname(), strlen( $root ) ) ] = hash_file( 'sha256', $file->getPathname() );
		}
		ksort( $actual, SORT_STRING );

		self::assertSame( $expected, $actual );
	}

	public function test_shipped_bootstrap_loads_only_scoped_classes_in_clean_process(): void {
		$command     = array( PHP_BINARY, PWSEC_PATH . 'tests/fixtures/scoped-runtime-probe.php', rtrim( PWSEC_PATH, '/' ) );
		$descriptors = array(
			1 => array( 'pipe', 'w' ),
			2 => array( 'pipe', 'w' ),
		);
		$process     = proc_open( $command, $descriptors, $pipes );
		self::assertIsResource( $process );

		$stdout = (string) stream_get_contents( $pipes[1] );
		$stderr = (string) stream_get_contents( $pipes[2] );
		fclose( $pipes[1] );
		fclose( $pipes[2] );
		self::assertSame( 0, proc_close( $process ), $stderr );

		self::assertSame(
			array(
				'loaded'                       => true,
				'webauthn_loaded_by_bootstrap' => false,
				'scoped_loader'                => true,
				'scoped_webauthn'              => true,
				'scoped_updater_absent'        => true,
				'scoped_parsers_absent'        => true,
				'scoped_installed'             => true,
				'scoped_static_init'           => true,
				'unprefixed_loader'            => false,
				'unprefixed_webauthn'          => false,
				'unprefixed_updater_absent'    => true,
				'unprefixed_installed'         => false,
				'unprefixed_composer'          => array(),
				'unique_composer_init'         => true,
				'scoper_bootstrap_file'        => false,
			),
			json_decode( $stdout, true, 512, JSON_THROW_ON_ERROR )
		);
	}

	private static function load_scoped_dependencies(): object {
		if ( null === self::$scoped_loader ) {
			$loader = require PWSEC_PATH . 'vendor-prefixed/autoload.php';
			self::assertIsObject( $loader );
			self::$scoped_loader = $loader;
		}
		return self::$scoped_loader;
	}
}
