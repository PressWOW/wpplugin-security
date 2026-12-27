<?php
/**
 * Standalone Multisite uninstall unit test.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

use PHPUnit\Framework\TestCase;

final class UninstallTest extends TestCase {

	public function test_multisite_uninstall_cleans_all_paginated_sites_sitemeta_and_usermeta(): void {
		$plugin_root = dirname( __DIR__, 3 );
		$fixture     = sys_get_temp_dir() . '/pwsec-uninstall-ms-' . bin2hex( random_bytes( 6 ) );
		self::assertTrue( mkdir( $fixture, 0775, true ) );

		$probe = <<<'PHP'
<?php
declare( strict_types=1 );

$plugin_root = $argv[1];
define( 'WP_UNINSTALL_PLUGIN', 'presswow-security/presswow-security.php' );

class wpdb {
	public string $prefix = 'wp_';
	public string $options = 'wp_options';
	public string $usermeta = 'wp_usermeta';
	public ?string $sitemeta = 'wp_sitemeta';
	/** @var array<int, string> */
	public array $queries = array();
	/** @var array<int, array<string, mixed>> */
	public array $deletes = array();

	public function esc_like( string $text ): string {
		return addcslashes( $text, '_%\\' );
	}

	public function prepare( string $query, mixed ...$args ): string {
		return vsprintf( str_replace( '%s', "'%s'", $query ), $args );
	}

	public function query( string $sql ): int {
		$this->queries[] = $sql;
		return 1;
	}

	public function delete( string $table, array $where, array $format = array() ): int {
		unset( $format );
		$this->deletes[] = array( 'table' => $table, 'where' => $where );
		return 1;
	}
}

$GLOBALS['wpdb']             = new wpdb();
$GLOBALS['pwsec_ms_sites']   = range( 1, 102 );
$GLOBALS['pwsec_ms_visits']  = array();
$GLOBALS['pwsec_ms_stack']   = array();
$GLOBALS['pwsec_ms_unsched'] = array();

function is_multisite(): bool {
	return true;
}

/**
 * @param array<string, mixed> $args
 * @return array<int, int>
 */
function get_sites( array $args = array() ): array {
	$offset = (int) ( $args['offset'] ?? 0 );
	$number = (int) ( $args['number'] ?? 100 );
	return array_slice( $GLOBALS['pwsec_ms_sites'], $offset, $number );
}

function switch_to_blog( int $blog_id ): bool {
	$GLOBALS['pwsec_ms_visits'][] = $blog_id;
	$GLOBALS['pwsec_ms_stack'][]  = array( $GLOBALS['wpdb']->prefix, $GLOBALS['wpdb']->options );
	$prefix                       = 1 === $blog_id ? 'wp_' : 'wp_' . $blog_id . '_';
	$GLOBALS['wpdb']->prefix      = $prefix;
	$GLOBALS['wpdb']->options     = $prefix . 'options';
	return true;
}

function restore_current_blog(): bool {
	$prev = array_pop( $GLOBALS['pwsec_ms_stack'] );
	if ( is_array( $prev ) ) {
		$GLOBALS['wpdb']->prefix  = $prev[0];
		$GLOBALS['wpdb']->options = $prev[1];
	}
	return true;
}

function wp_unschedule_hook( string $hook ): int {
	$GLOBALS['pwsec_ms_unsched'][] = $GLOBALS['wpdb']->prefix . ':' . $hook;
	return 1;
}

require $plugin_root . '/uninstall.php';

echo json_encode(
	array(
		'visited_count'    => count( $GLOBALS['pwsec_ms_visits'] ),
		'visited_first'    => $GLOBALS['pwsec_ms_visits'][0] ?? null,
		'visited_last'     => end( $GLOBALS['pwsec_ms_visits'] ),
		'stack_empty'      => array() === $GLOBALS['pwsec_ms_stack'],
		'restored_prefix'  => $GLOBALS['wpdb']->prefix,
		'unsched_count'    => count( $GLOBALS['pwsec_ms_unsched'] ),
		'has_site102_hook' => in_array( 'wp_102_:pwsec_passkey_daily_cleanup_follow_up', $GLOBALS['pwsec_ms_unsched'], true ),
		'has_site102_tbl'  => in_array( 'DROP TABLE IF EXISTS `wp_102_pwsec_passkey_credentials`', $GLOBALS['wpdb']->queries, true ),
		'has_site102_opt'  => in_array( "DELETE FROM wp_102_options WHERE option_name LIKE 'pwsec\_%'", $GLOBALS['wpdb']->queries, true ),
		'has_sitemeta'     => in_array( "DELETE FROM wp_sitemeta WHERE meta_key LIKE 'pwsec\_%'", $GLOBALS['wpdb']->queries, true ),
		'deletes'          => $GLOBALS['wpdb']->deletes,
	),
	JSON_THROW_ON_ERROR
);
PHP;

		try {
			self::assertIsInt( file_put_contents( $fixture . '/probe.php', $probe ) );
			$output = array();
			$code   = 0;
			exec(
				escapeshellarg( PHP_BINARY ) . ' ' . escapeshellarg( $fixture . '/probe.php' ) . ' ' . escapeshellarg( $plugin_root ) . ' 2>&1',
				$output,
				$code
			);
			self::assertSame( 0, $code, implode( "\n", $output ) );
			$result = json_decode( implode( "\n", $output ), true, 16, JSON_THROW_ON_ERROR );
			self::assertSame( 102, $result['visited_count'] );
			self::assertSame( 1, $result['visited_first'] );
			self::assertSame( 102, $result['visited_last'] );
			self::assertTrue( $result['stack_empty'] );
			self::assertSame( 'wp_', $result['restored_prefix'] );
			self::assertSame( 102 * 6, $result['unsched_count'] );
			self::assertTrue( $result['has_site102_hook'] );
			self::assertTrue( $result['has_site102_tbl'] );
			self::assertTrue( $result['has_site102_opt'] );
			self::assertTrue( $result['has_sitemeta'] );
			self::assertSame(
				array(
					array(
						'table' => 'wp_usermeta',
						'where' => array( 'meta_key' => '_pwsec_recent_authentication' ),
					),
				),
				$result['deletes']
			);
		} finally {
			if ( is_file( $fixture . '/probe.php' ) ) {
				unlink( $fixture . '/probe.php' );
			}
			if ( is_dir( $fixture ) ) {
				rmdir( $fixture );
			}
		}
	}
}
