<?php
/**
 * Plugin-specific boot smoke probes.
 *
 * Generic Plugin_Kernel and Console_Update_Client behavior is verified centrally
 * by root scripts/tests/plugin-kernel-test.php.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PHPUnit\Framework\TestCase;

final class Plugin_Boot_Smoke_Test extends TestCase {

	private string $plugin_dir;

	protected function setUp(): void {
		$this->plugin_dir = dirname( __DIR__, 3 );
	}

	public function test_entry_registers_early_pwmlang_option_path_and_blocks_multisite(): void {
		$probe = <<<'PHP'
<?php
declare( strict_types=1 );
define( 'ABSPATH', __DIR__ . '/' );
$GLOBALS['filters'] = array();
$GLOBALS['actions'] = array();
$GLOBALS['notices'] = 0;
$GLOBALS['died']    = false;
function plugin_dir_path( string $file ): string { return dirname( $file ) . '/'; }
function plugin_dir_url( string $file ): string { return ''; }
function plugin_basename( string $file ): string { return 'presswow-security/' . basename( $file ); }
function add_action( string $hook, callable $callback, int $priority = 10, int $accepted_args = 1 ): void {
	$GLOBALS['actions'][ $hook ][] = array( $callback, $priority, $accepted_args );
}
function add_filter( string $hook, callable $callback, int $priority = 10, int $accepted_args = 1 ): void {
	$GLOBALS['filters'][ $hook ] = $callback;
}
function register_activation_hook( string $file, callable $callback ): void {}
function register_deactivation_hook( string $file, callable $callback ): void {}
function is_multisite(): bool { return true; }
function esc_html__( string $text ): string { return $text; }
function wp_admin_notice( string $msg, array $args = array() ): void { ++$GLOBALS['notices']; }
function deactivate_plugins( string $plugin ): void {}
function wp_die(): void { $GLOBALS['died'] = true; throw new RuntimeException( 'died' ); }
require __ENTRY_FILE__;

$paths = ( $GLOBALS['filters']['pwmlang_option_paths'] )( array() );
$ms_ok = pwsec_check_product_requirements();
foreach ( $GLOBALS['actions']['admin_notices'] ?? array() as $entry ) {
	( $entry[0] )();
}
try {
	pwsec_activate( false );
} catch ( RuntimeException ) {}

echo json_encode(
	array(
		'paths'         => $paths,
		'multisite_ok'  => $ms_ok,
		'notice_count'  => $GLOBALS['notices'],
		'activate_died' => $GLOBALS['died'],
	),
	JSON_THROW_ON_ERROR
);
PHP;
		$result = json_decode(
			$this->run_probe( str_replace( '__ENTRY_FILE__', var_export( $this->plugin_dir . '/presswow-security.php', true ), $probe ) ),
			true,
			16,
			JSON_THROW_ON_ERROR
		);
		self::assertSame(
			array(
				array(
					'option' => 'pwsec_feature_maintenance_mode_settings',
					'path'   => 'pwsec_maintenance_mode_message',
					'type'   => 'string',
				),
			),
			$result['paths']
		);
		self::assertFalse( $result['multisite_ok'] );
		self::assertSame( 1, $result['notice_count'] );
		self::assertTrue( $result['activate_died'] );
	}

	public function test_uninstall_exits_cleanly_without_wp_uninstall_plugin_constant(): void {
		$probe = <<<'PHP'
<?php
declare( strict_types=1 );
function wp_unschedule_hook(): void { exit( 1 ); }
require __UNINSTALL_FILE__;
exit( 1 );
PHP;
		$output = $this->run_probe(
			str_replace( '__UNINSTALL_FILE__', var_export( $this->plugin_dir . '/uninstall.php', true ), $probe )
		);
		self::assertSame( '', $output );
	}

	public function test_plugin_partitions_shared_and_admin_services_without_eager_textdomain(): void {
		$probe = <<<'PHP'
<?php
declare( strict_types=1 );
$root     = $argv[1];
$is_admin = '1' === ( $argv[2] ?? '0' );
define( 'ABSPATH', $root . '/' );
define( 'PWSEC_VERSION', '0.0.0' );
define( 'PWSEC_FILE', $root . '/presswow-security.php' );
define( 'PWSEC_PATH', $root . '/' );
define( 'PWSEC_URL', 'https://example.test/wp-content/plugins/presswow-security/' );
define( 'PWSEC_BASENAME', 'presswow-security/presswow-security.php' );
$GLOBALS['actions'] = array();
$GLOBALS['filters'] = array();
$GLOBALS['i18n']    = 0;
function is_admin(): bool { global $is_admin; return (bool) $is_admin; }
function get_option( string $key, mixed $fallback = false ): mixed { return 'pwsec_active_features' === $key ? array() : $fallback; }
function update_option( string $key, mixed $value, bool $autoload = true ): bool { return true; }
function add_action( string $hook, mixed $cb ): bool { $GLOBALS['actions'][ $hook ][] = $cb; return true; }
function has_action( string $hook, mixed $cb = false ): bool { return ! empty( $GLOBALS['actions'][ $hook ] ); }
function add_filter( string $hook, mixed $cb ): bool { $GLOBALS['filters'][ $hook ][] = $cb; return true; }
function sanitize_key( string $key ): string { return strtolower( (string) preg_replace( '/[^a-z0-9_\\-]/', '', $key ) ); }
function __( string $text ): string { return $text; }
function esc_html( string $text ): string { return $text; }
function _doing_it_wrong(): void {}
function load_plugin_textdomain(): bool { ++$GLOBALS['i18n']; return true; }
require_once $root . '/vendor-prefixed/autoload.php';
$plugin = PressWOW\Security\Plugin::instance();
$plugin->init();
$plugin->init();
echo json_encode( array(
	'feature_settings' => null !== $plugin->get_service( 'feature_settings' ),
	'tool_box'         => isset( $GLOBALS['actions']['tool_box'] ),
	'textdomain_calls' => $GLOBALS['i18n'],
), JSON_THROW_ON_ERROR );
PHP;

		foreach ( array( '0' => false, '1' => true ) as $flag => $expected_admin ) {
			$result = json_decode( $this->run_probe( $probe, array( $this->plugin_dir, (string) $flag ) ), true, 16, JSON_THROW_ON_ERROR );
			self::assertSame(
				array(
					'feature_settings' => $expected_admin,
					'tool_box'         => $expected_admin,
					'textdomain_calls' => 0,
				),
				$result
			);
		}
	}

	/**
	 * @param array<int, string> $args
	 */
	private function run_probe( string $php_code, array $args = array() ): string {
		$probe_file = sys_get_temp_dir() . '/pwsec-boot-probe-' . bin2hex( random_bytes( 6 ) ) . '.php';
		try {
			self::assertIsInt( file_put_contents( $probe_file, $php_code ) );
			$cmd = escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $probe_file );
			foreach ( $args as $arg ) {
				$cmd .= ' ' . escapeshellarg( $arg );
			}
			$output = array();
			$code   = 0;
			exec( $cmd . ' 2>&1', $output, $code );
			self::assertSame( 0, $code, implode( "\n", $output ) );
			return implode( "\n", $output );
		} finally {
			if ( is_file( $probe_file ) ) {
				unlink( $probe_file );
			}
		}
	}
}
