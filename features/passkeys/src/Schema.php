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

	public function __construct( private readonly wpdb $database ) {}

	public function ensure_installed(): void {
		if ( self::installed_version() < self::VERSION || ! $this->is_valid() ) {
			$this->install();
		}
	}

	public function install(): void {
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		foreach ( $this->statements() as $statement ) {
			dbDelta( $statement );
		}
		if ( ! $this->is_valid() ) {
			throw new RuntimeException( 'The PressWOW Security passkey database schema could not be installed.' );
		}
		if ( ! update_option( self::VERSION_OPTION, self::VERSION, true ) ) {
			wp_set_option_autoload( self::VERSION_OPTION, true );
		}
	}

	public function is_valid(): bool {
		$tables = array_values( $this->table_names() );
		$rows   = $this->database->get_results(
			$this->database->prepare( 'SHOW TABLE STATUS WHERE Name IN (%s, %s, %s, %s)', ...$tables ),
			ARRAY_A
		);
		if ( ! is_array( $rows ) || count( $rows ) !== count( $tables ) ) {
			return false;
		}
		foreach ( $rows as $status ) {
			if ( 'InnoDB' !== ( $status['Engine'] ?? null ) ) {
				return false;
			}
		}
		return true;
	}

	/** @return array{users:string,credentials:string,ceremonies:string,rate_limits:string} */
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
		return (int) get_option( self::VERSION_OPTION, 0 );
	}

	/** @return array<int, string> */
	private function statements(): array {
		$t  = $this->table_names();
		$cc = $this->database->get_charset_collate();

		return array(
			"CREATE TABLE {$t['users']} (
				user_id bigint(20) unsigned NOT NULL,
				user_handle binary(64) NOT NULL,
				created_at datetime NOT NULL,
				PRIMARY KEY  (user_id),
				UNIQUE KEY user_handle (user_handle)
			) ENGINE=InnoDB {$cc};",
			"CREATE TABLE {$t['credentials']} (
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
			) ENGINE=InnoDB {$cc};",
			"CREATE TABLE {$t['ceremonies']} (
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
			) ENGINE=InnoDB {$cc};",
			"CREATE TABLE {$t['rate_limits']} (
				bucket_key varchar(128) NOT NULL,
				attempts int(10) unsigned NOT NULL DEFAULT 0,
				expires_at datetime NOT NULL,
				PRIMARY KEY  (bucket_key),
				KEY expires_at (expires_at)
			) ENGINE=InnoDB {$cc};",
		);
	}
}
