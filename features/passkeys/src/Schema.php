<?php
/**
 * Passkey database schema installation and validation.
 *
 * @package PressWOW\Security\Features\Passkeys
 */

declare( strict_types=1 );

namespace PressWOW\Security\Features\Passkeys;

use RuntimeException;
use wpdb;

final class Schema {

	public const VERSION = 5;

	public const VERSION_OPTION = 'pwsec_passkey_schema_version';

	public const LEGACY_VERSION_OPTION = 'pwsec_schema_version';

	public function __construct( private wpdb $database ) {}

	public function ensure_installed(): void {
		if ( self::installed_version() < self::VERSION || ! $this->is_valid() ) {
			$this->install();
			return;
		}

		if ( ! array_key_exists( self::VERSION_OPTION, wp_load_alloptions() ) ) {
			wp_set_option_autoload( self::VERSION_OPTION, true );
		}
	}

	public function install(): void {
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		if ( self::installed_version() < self::VERSION ) {
			$this->reset_legacy_state();
		}

		foreach ( $this->statements() as $statement ) {
			dbDelta( $statement );
		}

		if ( ! $this->is_valid() ) {
			throw new RuntimeException( 'The PressWOW Security passkey database schema could not be installed.' );
		}

		$updated = update_option( self::VERSION_OPTION, self::VERSION, true );
		if ( ! $updated ) {
			wp_set_option_autoload( self::VERSION_OPTION, true );
		}
		delete_option( self::LEGACY_VERSION_OPTION );
	}

	public function is_valid(): bool {
		foreach ( $this->table_names() as $table ) {
			$status = $this->database->get_row(
				$this->database->prepare( 'SHOW TABLE STATUS LIKE %s', $this->database->esc_like( $table ) ),
				ARRAY_A
			);
			if ( ! is_array( $status ) || 'InnoDB' !== ( $status['Engine'] ?? null ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * @return array{users:string,credentials:string,ceremonies:string,rate_limits:string}
	 */
	public function table_names(): array {
		$prefix = $this->database->prefix . 'pwsec_passkey_';
		return array(
			'users'       => $prefix . 'users',
			'credentials' => $prefix . 'credentials',
			'ceremonies'  => $prefix . 'ceremonies',
			'rate_limits' => $prefix . 'rate_limits',
		);
	}

	public static function installed_version(): int {
		$current = get_option( self::VERSION_OPTION, null );
		if ( null !== $current && false !== $current ) {
			return (int) $current;
		}

		return (int) get_option( self::LEGACY_VERSION_OPTION, 0 );
	}

	/**
	 * @return array<int, string>
	 */
	private function statements(): array {
		$tables            = $this->table_names();
		$charset_collation = $this->database->get_charset_collate();

		return array(
			"CREATE TABLE {$tables['users']} (
				user_id bigint(20) unsigned NOT NULL,
				user_handle binary(64) NOT NULL,
				created_at datetime NOT NULL,
				PRIMARY KEY  (user_id),
				UNIQUE KEY user_handle (user_handle)
			) ENGINE=InnoDB {$charset_collation};",
			"CREATE TABLE {$tables['credentials']} (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				user_id bigint(20) unsigned NOT NULL,
				credential_id longblob NOT NULL,
				credential_id_hash binary(32) NOT NULL,
				credential_source longblob NOT NULL,
				signature_counter bigint(20) unsigned NOT NULL DEFAULT 0,
				counter_revision bigint(20) unsigned NOT NULL DEFAULT 0,
				transports varchar(255) NOT NULL DEFAULT '[]',
				authenticator_attachment varchar(32) NULL,
				backup_eligible tinyint(1) unsigned NOT NULL DEFAULT 0,
				backup_state tinyint(1) unsigned NOT NULL DEFAULT 0,
				aaguid binary(16) NULL,
				label varchar(100) NOT NULL DEFAULT '',
				created_at datetime NOT NULL,
				last_used_at datetime NULL,
				PRIMARY KEY  (id),
				UNIQUE KEY credential_id_hash (credential_id_hash),
				KEY user_id (user_id),
				KEY last_used_at (last_used_at)
			) ENGINE=InnoDB {$charset_collation};",
			"CREATE TABLE {$tables['ceremonies']} (
				token_hash binary(32) NOT NULL,
				purpose varchar(32) NOT NULL,
				user_id bigint(20) unsigned NULL,
				session_hash binary(32) NULL,
				relying_party_id varchar(253) NOT NULL,
				origin varchar(512) NOT NULL,
				options longblob NOT NULL,
				context longblob NULL,
				created_at datetime NOT NULL,
				expires_at datetime NOT NULL,
				consumed_at datetime NULL,
				PRIMARY KEY  (token_hash),
				KEY purpose_expires (purpose, expires_at),
				KEY user_id (user_id),
				KEY expires_at (expires_at)
			) ENGINE=InnoDB {$charset_collation};",
			"CREATE TABLE {$tables['rate_limits']} (
				bucket_key varchar(128) NOT NULL,
				attempts int(10) unsigned NOT NULL DEFAULT 0,
				expires_at datetime NOT NULL,
				PRIMARY KEY  (bucket_key),
				KEY expires_at (expires_at)
			) ENGINE=InnoDB {$charset_collation};",
		);
	}

	private function reset_legacy_state(): void {
		$tables = array_merge(
			array_values( $this->table_names() ),
			array(
				$this->database->prefix . 'pwsec_passkey_security_events',
				$this->database->prefix . 'pwsec_security_events',
				$this->database->prefix . 'pwsec_rate_limits',
			)
		);

		foreach ( $tables as $table ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table identifiers.
			$this->database->query( "DROP TABLE IF EXISTS `{$table}`" );
		}

		delete_metadata( 'user', 0, '_pwsec_recent_authentication', '', true );
		delete_option( 'pwsec_deleted_user_cleanup_retries' );
		delete_option( 'pwsec_passkey_deleted_user_cleanup_retries' );

		foreach (
			array(
				'pwsec_daily_cleanup',
				'pwsec_daily_cleanup_follow_up',
				'pwsec_deleted_user_cleanup_retry',
				'pwsec_passkey_daily_cleanup_follow_up',
				'pwsec_passkey_deleted_user_cleanup_retry',
			) as $hook
		) {
			wp_unschedule_hook( $hook );
		}
	}
}
