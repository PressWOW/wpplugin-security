<?php
/**
 * Plugin structure and bootstrap behavior tests.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PHPUnit\Framework\TestCase;
use PressWOW\Security\Admin\Feature_Manager;
use PressWOW\Security\Features\Feature_Loader;
use PressWOW\Security\Plugin;

final class Plugin_Structure_Test extends TestCase {

	protected function setUp(): void {
		$GLOBALS['pwsec_test_options']         = array();
		$GLOBALS['pwsec_test_option_autoload'] = array();
		$GLOBALS['pwsec_test_option_writes']   = array();
		$GLOBALS['pwsec_test_hooks']           = array();
		$GLOBALS['pwsec_test_callbacks']       = array();
		update_option( 'pwsec_active_features', array() );
		if ( function_exists( 'delete_option' ) ) {
			delete_option( 'pwsec_active_features_autoload_version' );
		}
	}

	protected function tearDown(): void {
		$GLOBALS['pwsec_test_option_autoload'] = array();
		$GLOBALS['pwsec_test_option_writes']   = array();
		if ( function_exists( 'delete_option' ) ) {
			delete_option( 'pwsec_active_features' );
			delete_option( 'pwsec_active_features_autoload_version' );
		}
	}

	public function test_all_features_are_discovered_and_inactive_by_default(): void {
		$manager = new Feature_Manager();
		$all     = $manager->get_all_features();

		foreach ( array( 'maintenance-mode', 'passkeys', 'secret-preview-link' ) as $slug ) {
			self::assertArrayHasKey( $slug, $all );
			self::assertNotContains( $slug, $manager->get_active_slugs() );
		}

		$loader = new Feature_Loader( $manager );
		$loader->register_hooks();

		foreach ( array( 'maintenance-mode', 'passkeys', 'secret-preview-link' ) as $slug ) {
			self::assertNull( $loader->get_loaded_feature( $slug ) );
		}
	}

	public function test_manifest_discovery_and_loading_follow_activation_state(): void {
		$inactive_loader = new Feature_Loader( new Feature_Manager() );
		$inactive_loader->register_hooks();
		self::assertNull( $inactive_loader->get_loaded_feature( 'passkeys' ) );

		update_option( 'pwsec_active_features', array( 'passkeys', 'passkeys', 'unknown' ) );
		$GLOBALS['pwsec_test_option_writes'] = array();
		$active_manager                      = new Feature_Manager();
		self::assertSame( array( 'passkeys' ), $active_manager->get_active_slugs() );
		self::assertSame(
			array( 'passkeys', 'passkeys', 'unknown' ),
			get_option( 'pwsec_active_features' )
		);
		if ( ! function_exists( 'wp_load_alloptions' ) ) {
			self::assertSame( array(), $GLOBALS['pwsec_test_option_writes'] );
		}

		$active_manager->migrate_autoload_policy();
		self::assertSame( array( 'passkeys' ), get_option( 'pwsec_active_features' ) );
		self::assertSame( 2, (int) get_option( 'pwsec_active_features_autoload_version' ) );
		if ( ! function_exists( 'wp_load_alloptions' ) ) {
			self::assertTrue( $GLOBALS['pwsec_test_option_autoload']['pwsec_active_features'] ?? false );
			self::assertTrue( $GLOBALS['pwsec_test_option_autoload']['pwsec_active_features_autoload_version'] ?? false );
		}
	}

	public function test_plugin_initialization_is_idempotent(): void {
		$plugin = Plugin::instance();
		$plugin->init();
		$manager     = $plugin->get_service( 'feature_manager' );
		$first_hooks = $GLOBALS['pwsec_test_hooks'] ?? array();

		self::assertNotNull( $manager );

		$plugin->init();

		self::assertSame( $manager, $plugin->get_service( 'feature_manager' ) );
		self::assertSame( $first_hooks, $GLOBALS['pwsec_test_hooks'] ?? array() );
	}

	public function test_plugin_partitions_shared_and_admin_services_by_request_audience(): void {
		$plugin_root = dirname( __DIR__, 3 );
		$fixture     = sys_get_temp_dir() . '/pwsec-audience-' . bin2hex( random_bytes( 6 ) );
		self::assertTrue( mkdir( $fixture, 0775, true ) );

		$probe = <<<'PHP'
<?php
declare( strict_types=1 );

$plugin_root = $argv[1];
$is_admin    = '1' === ( $argv[2] ?? '0' );

define( 'ABSPATH', $plugin_root . '/' );
define( 'PWSEC_VERSION', '0.0.0' );
define( 'PWSEC_FILE', $plugin_root . '/presswow-security.php' );
define( 'PWSEC_PATH', $plugin_root . '/' );
define( 'PWSEC_URL', 'https://example.test/wp-content/plugins/presswow-security/' );
define( 'PWSEC_BASENAME', 'presswow-security/presswow-security.php' );

$GLOBALS['pwsec_probe_options'] = array( 'pwsec_active_features' => array() );
$GLOBALS['pwsec_probe_actions'] = array();
$GLOBALS['pwsec_probe_filters'] = array();

function is_admin(): bool {
	global $is_admin;
	return (bool) $is_admin;
}
function get_option( string $key, mixed $fallback = false ): mixed {
	return $GLOBALS['pwsec_probe_options'][ $key ] ?? $fallback;
}
function update_option( string $key, mixed $value, bool $autoload = true ): bool {
	unset( $autoload );
	$GLOBALS['pwsec_probe_options'][ $key ] = $value;
	return true;
}
function add_action( string $hook, mixed $callback, int $priority = 10, int $accepted_args = 1 ): bool {
	$GLOBALS['pwsec_probe_actions'][ $hook ][] = array( $callback, $priority, $accepted_args );
	return true;
}
function has_action( string $hook, mixed $callback = false ): int|bool {
	$callbacks = $GLOBALS['pwsec_probe_actions'][ $hook ] ?? array();
	if ( false === $callback ) {
		return array() !== $callbacks;
	}
	foreach ( $callbacks as $registered ) {
		if ( $callback === $registered[0] ) {
			return $registered[1];
		}
	}
	return false;
}
function add_filter( string $hook, mixed $callback, int $priority = 10, int $accepted_args = 1 ): bool {
	$GLOBALS['pwsec_probe_filters'][ $hook ][] = array( $callback, $priority, $accepted_args );
	return true;
}
function sanitize_key( string $key ): string {
	return strtolower( (string) preg_replace( '/[^a-z0-9_\\-]/', '', $key ) );
}
function __( string $text, string $domain = '' ): string {
	unset( $domain );
	return $text;
}
function esc_html( string $text ): string {
	return $text;
}
function _doing_it_wrong( string $fn, string $msg, string $ver ): void {
	unset( $fn, $msg, $ver );
}
$GLOBALS['pwsec_probe_textdomain_calls'] = 0;
function load_plugin_textdomain( string $domain, bool $deprecated = false, string $path = '' ): bool {
	unset( $domain, $deprecated, $path );
	++$GLOBALS['pwsec_probe_textdomain_calls'];
	return true;
}

require_once $plugin_root . '/vendor-prefixed/autoload.php';

$plugin = PressWOW\Security\Plugin::instance();
$plugin->init();

$result = array(
	'feature_manager'    => null !== $plugin->get_service( 'feature_manager' ),
	'feature_loader'     => null !== $plugin->get_service( 'feature_loader' ),
	'feature_settings'   => null !== $plugin->get_service( 'feature_settings' ),
	'feature_list_page'  => null !== $plugin->get_service( 'feature_list_page' ),
	'ability_categories' => isset( $GLOBALS['pwsec_probe_actions']['wp_abilities_api_categories_init'] ),
	'rest_no_store'      => isset( $GLOBALS['pwsec_probe_filters']['rest_post_dispatch'] ),
	'textdomain_calls'   => $GLOBALS['pwsec_probe_textdomain_calls'],
	'tool_box'           => isset( $GLOBALS['pwsec_probe_actions']['tool_box'] ),
);

echo json_encode( $result, JSON_THROW_ON_ERROR );
PHP;

		try {
			self::assertIsInt( file_put_contents( $fixture . '/probe.php', $probe ) );

			$frontend = $this->run_json_probe( $fixture . '/probe.php', array( $plugin_root, '0' ) );
			self::assertSame(
				array(
					'feature_manager'    => true,
					'feature_loader'     => true,
					'feature_settings'   => false,
					'feature_list_page'  => false,
					'ability_categories' => true,
					'rest_no_store'      => true,
					'textdomain_calls'   => 0,
					'tool_box'           => false,
				),
				$frontend
			);

			$admin = $this->run_json_probe( $fixture . '/probe.php', array( $plugin_root, '1' ) );
			self::assertSame(
				array(
					'feature_manager'    => true,
					'feature_loader'     => true,
					'feature_settings'   => true,
					'feature_list_page'  => true,
					'ability_categories' => true,
					'rest_no_store'      => true,
					'textdomain_calls'   => 0,
					'tool_box'           => true,
				),
				$admin
			);
		} finally {
			$this->remove_fixture( $fixture );
		}
	}

	public function test_console_updates_register_when_scoped_dependencies_are_missing(): void {
		$this->run_console_bootstrap_probe( '7.2', 'dependencies' );
	}

	public function test_console_updates_register_when_wordpress_requirements_fail(): void {
		$this->run_console_bootstrap_probe( '7.1', 'WordPress 7.2' );
	}

	public function test_missing_console_client_is_fail_safe_without_autoloading(): void {
		$fixture   = sys_get_temp_dir() . '/pwsec-missing-client-' . bin2hex( random_bytes( 6 ) );
		$generated = $fixture . '/src/Generated';
		self::assertTrue( mkdir( $generated, 0775, true ) );
		self::assertTrue( copy( PWSEC_PATH . 'src/Generated/Plugin_Kernel.php', $generated . '/Plugin_Kernel.php' ) );
		$probe = <<<'PHP'
<?php
declare( strict_types=1 );
define( 'PWSEC_FILE', __DIR__ . '/presswow-security.php' );
define( 'PWSEC_PATH', __DIR__ . '/' );
$GLOBALS['filters'] = array();
$GLOBALS['autoload_calls'] = array();
function add_filter( string $hook, callable $callback, int $priority = 10, int $accepted_args = 1 ): void { $GLOBALS['filters'][ $hook ] = array( $callback, $priority, $accepted_args ); }
function plugin_basename( string $file ): string { return 'presswow-security/' . basename( $file ); }
spl_autoload_register( static function ( string $class ): void { $GLOBALS['autoload_calls'][] = $class; throw new RuntimeException( 'Unexpected autoload: ' . $class ); } );
require __DIR__ . '/src/Generated/Plugin_Kernel.php';
$thrown = false;
try {
	PressWOW\Security\Generated\Plugin_Kernel::init_update_checker();
} catch ( Throwable $error ) {
	$thrown = true;
}
exit( ! $thrown && array() === $GLOBALS['autoload_calls'] && array() === $GLOBALS['filters'] ? 0 : 1 );
PHP;

		try {
			self::assertIsInt( file_put_contents( $fixture . '/probe.php', $probe ) );
			$output = array();
			$code   = 0;
			exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $fixture . '/probe.php' ) . ' 2>&1', $output, $code );
			self::assertSame( 0, $code, implode( "\n", $output ) );
		} finally {
			$this->remove_fixture( $fixture );
		}
	}

	/**
	 * @param array<int, string> $args
	 * @return array<string, mixed>
	 */
	private function run_json_probe( string $script, array $args ): array {
		$command = escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $script );
		foreach ( $args as $arg ) {
			$command .= ' ' . escapeshellarg( $arg );
		}
		$output = array();
		$code   = 0;
		exec( $command . ' 2>&1', $output, $code );
		self::assertSame( 0, $code, implode( "\n", $output ) );

		$decoded = json_decode( implode( "\n", $output ), true, 16, JSON_THROW_ON_ERROR );
		self::assertIsArray( $decoded );

		return $decoded;
	}

	private function run_console_bootstrap_probe( string $wordpress_version, string $expected_notice ): void {
		$fixture   = sys_get_temp_dir() . '/pwsec-bootstrap-' . bin2hex( random_bytes( 6 ) );
		$generated = $fixture . '/src/Generated';
		self::assertTrue( mkdir( $generated, 0775, true ) );
		self::assertTrue( copy( PWSEC_PATH . 'presswow-security.php', $fixture . '/presswow-security.php' ) );
		self::assertTrue( copy( PWSEC_PATH . 'src/Generated/Plugin_Kernel.php', $generated . '/Plugin_Kernel.php' ) );
		self::assertTrue( copy( PWSEC_PATH . 'src/Generated/Console_Update_Client.php', $generated . '/Console_Update_Client.php' ) );
		$probe = <<<'PHP'
<?php
declare( strict_types=1 );
define( 'ABSPATH', __DIR__ . '/' );
$wp_version = __WORDPRESS_VERSION__;
$GLOBALS['actions'] = array();
$GLOBALS['filters'] = array();
function plugin_dir_path( string $file ): string { return dirname( $file ) . '/'; }
function plugin_dir_url( string $file ): string { return ''; }
function plugin_basename( string $file ): string { return 'presswow-security/' . basename( $file ); }
function add_action( string $hook, callable $callback, int $priority = 10, int $accepted_args = 1 ): void { $GLOBALS['actions'][ $hook ][] = array( $callback, $priority, $accepted_args ); }
function add_filter( string $hook, callable $callback, int $priority = 10, int $accepted_args = 1 ): void { $GLOBALS['filters'][ $hook ] = array( $callback, $priority, $accepted_args ); }
function register_activation_hook( string $file, callable $callback ): void {}
function register_deactivation_hook( string $file, callable $callback ): void {}
function is_multisite(): bool { return false; }
function __( string $message, string $domain = '' ): string { return $message; }
function esc_html( string $message ): string { return $message; }
function esc_html__( string $message, string $domain = '' ): string { return $message; }
require __DIR__ . '/presswow-security.php';
foreach ( array( 'plugins_loaded', 'init' ) as $hook ) {
	$GLOBALS['actions'][ $hook ] ??= array();
	usort( $GLOBALS['actions'][ $hook ], static fn ( array $left, array $right ): int => $left[1] <=> $right[1] );
	foreach ( $GLOBALS['actions'][ $hook ] as $registration ) { $registration[0](); }
}
ob_start();
foreach ( $GLOBALS['actions']['admin_notices'] ?? array() as $registration ) { $registration[0](); }
$notices = (string) ob_get_clean();
$valid =
	class_exists( PressWOW\Security\Generated\Console_Update_Client::class, false )
	&& 3 === count( array_intersect_key( $GLOBALS['filters'], array_fill_keys( array( 'update_plugins_console.presswow.com', 'plugins_api', 'upgrader_pre_download' ), true ) ) )
	&& isset( $GLOBALS['filters']['update_plugins_console.presswow.com'] )
	&& isset( $GLOBALS['filters']['plugins_api'] )
	&& isset( $GLOBALS['filters']['upgrader_pre_download'] )
	&& str_contains( $notices, __EXPECTED_NOTICE__ );
if ( ! $valid ) {
	fwrite( STDERR, json_encode( array( 'actions' => array_keys( $GLOBALS['actions'] ), 'filters' => array_keys( $GLOBALS['filters'] ), 'notices' => $notices, 'client' => class_exists( PressWOW\Security\Generated\Console_Update_Client::class, false ), 'init_function' => function_exists( 'pwsec_init' ), 'update_function' => function_exists( 'pwsec_init_update_checker' ) ) ) );
}
exit( $valid ? 0 : 1 );
PHP;
		$probe = str_replace(
			array( '__WORDPRESS_VERSION__', '__EXPECTED_NOTICE__' ),
			array( var_export( $wordpress_version, true ), var_export( $expected_notice, true ) ),
			$probe
		);

		try {
			self::assertIsInt( file_put_contents( $fixture . '/probe.php', $probe ) );
			$output = array();
			$code   = 0;
			exec( escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $fixture . '/probe.php' ) . ' 2>&1', $output, $code );
			self::assertSame( 0, $code, implode( "\n", $output ) );
		} finally {
			$this->remove_fixture( $fixture );
		}
	}

	private function remove_fixture( string $fixture ): void {
		if ( ! is_dir( $fixture ) ) {
			return;
		}
		$iterator = new RecursiveIteratorIterator(
			new RecursiveDirectoryIterator( $fixture, FilesystemIterator::SKIP_DOTS ),
			RecursiveIteratorIterator::CHILD_FIRST
		);
		foreach ( $iterator as $entry ) {
			$entry->isDir() ? rmdir( $entry->getPathname() ) : unlink( $entry->getPathname() );
		}
		rmdir( $fixture );
	}
}
