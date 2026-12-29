<?php
/**
 * Capability-gated E2E state controls for PressWOW Security.
 *
 * Mapped only into the disposable wp-env test site and excluded from release archives.
 *
 * @package PressWOW\Security\Tests
 */

declare( strict_types=1 );

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

add_action(
	'rest_api_init',
	static function (): void {
		$permission = static function ( WP_REST_Request $request ): bool {
			$nonce = $request->get_header( 'X-WP-Nonce' );
			return current_user_can( 'manage_options' )
				&& is_string( $nonce )
				&& false !== wp_verify_nonce( $nonce, 'wp_rest' );
		};

		$reset_handler = static function ( WP_REST_Request $request ): WP_REST_Response {
			global $wpdb;

			$params = $request->get_json_params();
			$params = is_array( $params ) ? $params : array();

			if ( true === ( $params['rate_limits_only'] ?? false ) ) {
				$wpdb->query( "DELETE FROM {$wpdb->prefix}pwsec_passkey_rate_limits" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table name in test-only code.
				return new WP_REST_Response( array( 'reset' => true ) );
			}

			if ( isset( $params['clear_recent_auth'] ) && is_string( $params['clear_recent_auth'] ) ) {
				$user = get_user_by( 'login', $params['clear_recent_auth'] );
				if ( $user instanceof WP_User ) {
					delete_user_meta( $user->ID, '_pwsec_recent_authentication' );
				}
				return new WP_REST_Response( array( 'reset' => true ) );
			}

			foreach (
				array(
					$wpdb->prefix . 'pwsec_passkey_credentials',
					$wpdb->prefix . 'pwsec_passkey_users',
					$wpdb->prefix . 'pwsec_passkey_ceremonies',
					$wpdb->prefix . 'pwsec_passkey_rate_limits',
				) as $table
			) {
				$wpdb->query( "DELETE FROM {$table}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table names in test-only code.
			}

			delete_metadata( 'user', 0, '_pwsec_recent_authentication', '', true );
			$active_features = is_array( $params['active_features'] ?? null )
				? array_values( array_filter( $params['active_features'], 'is_string' ) )
				: array( 'passkeys' );
			update_option( 'pwsec_active_features', $active_features, true );
			update_option( 'users_can_register', 1, false );

			if ( true === ( $params['clear_site_access'] ?? false ) ) {
				delete_option( 'pwsec_feature_maintenance_mode_settings' );
				$fixture_ids = get_posts(
					array(
						'post_type'      => 'page',
						'post_status'    => 'any',
						'posts_per_page' => -1,
						'fields'         => 'ids',
						'meta_key'       => '_pwsec_e2e_site_access_fixture', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Test-only cleanup.
						'meta_value'     => '1', // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_value -- Test-only cleanup.
					)
				);
				foreach ( $fixture_ids as $fixture_id ) {
					wp_delete_post( (int) $fixture_id, true );
				}
			}

			return new WP_REST_Response(
				array(
					'reset' => true,
					'now'   => time(),
				)
			);
		};

		register_rest_route(
			'pwsec-test/v1',
			'/reset',
			array(
				'methods'             => 'POST',
				'permission_callback' => $permission,
				'callback'            => $reset_handler,
			)
		);

		register_rest_route(
			'pwsec-test/v1',
			'/ensure-user',
			array(
				'methods'             => 'POST',
				'permission_callback' => $permission,
				'callback'            => static function ( WP_REST_Request $request ): WP_REST_Response|WP_Error {
					$data     = $request->get_json_params();
					$login    = is_array( $data ) && is_string( $data['login'] ?? null ) ? $data['login'] : '';
					$password = is_array( $data ) && is_string( $data['password'] ?? null ) ? $data['password'] : '';
					$role     = is_array( $data ) && is_string( $data['role'] ?? null ) ? $data['role'] : 'subscriber';
					if ( '' === $login || '' === $password ) {
						return new WP_Error( 'pwsec_e2e_invalid_user', 'Invalid E2E user request.', array( 'status' => 400 ) );
					}

					$existing = get_user_by( 'login', $login );
					if ( $existing instanceof WP_User ) {
						wp_set_password( $password, $existing->ID );
						return new WP_REST_Response( array( 'id' => $existing->ID ) );
					}

					$created = wp_insert_user(
						array(
							'user_login' => $login,
							'user_email' => $login . '@example.test',
							'user_pass'  => $password,
							'role'       => $role,
						)
					);
					if ( is_wp_error( $created ) ) {
						return $created;
					}

					return new WP_REST_Response( array( 'id' => (int) $created ) );
				},
			)
		);

		register_rest_route(
			'pwsec-test/v1',
			'/fixture-page',
			array(
				'methods'             => 'POST',
				'permission_callback' => $permission,
				'callback'            => static function ( WP_REST_Request $request ): WP_REST_Response|WP_Error {
					$data    = $request->get_json_params();
					$title   = is_array( $data ) && is_string( $data['title'] ?? null ) ? $data['title'] : 'Fixture Page';
					$status  = is_array( $data ) && is_string( $data['status'] ?? null ) ? $data['status'] : 'draft';
					$content = is_array( $data ) && is_string( $data['content'] ?? null ) ? $data['content'] : '';

					$post_id = wp_insert_post(
						array(
							'post_type'    => 'page',
							'post_status'  => $status,
							'post_title'   => $title,
							'post_content' => $content,
						),
						true
					);
					if ( is_wp_error( $post_id ) ) {
						return $post_id;
					}

					add_post_meta( (int) $post_id, '_pwsec_e2e_site_access_fixture', '1', true );

					return new WP_REST_Response(
						array(
							'id'   => (int) $post_id,
							'link' => '/?page_id=' . (int) $post_id,
						)
					);
				},
			)
		);

		register_rest_route(
			'pwsec-e2e/v1',
			'/plugin-information',
			array(
				'methods'             => 'GET',
				'permission_callback' => $permission,
				'callback'            => static function (): WP_REST_Response {
					if ( ! defined( 'PW_CONSOLE_USER' ) ) {
						define( 'PW_CONSOLE_USER', 'artifact-user' );
					}
					if ( ! defined( 'PW_CONSOLE_LICENSE' ) ) {
						define( 'PW_CONSOLE_LICENSE', 'artifact-license' );
					}

					$digest   = str_repeat( 'a', 64 );
					$package  = 'https://console.presswow.com/wp-json/presswow-console/v1/plugins/presswow-security/versions/'
						. rawurlencode( PWSEC_VERSION )
						. '/package?sha256=' . $digest;
					$metadata = array(
						'name'              => 'PressWOW Security & Privacy',
						'slug'              => 'presswow-security',
						'version'           => PWSEC_VERSION,
						'homepage'          => 'https://presswow.com/security',
						'requires'          => '7.2',
						'requires_php'      => '8.5',
						'tested'            => '7.2',
						'short_description' => 'Security and privacy features for WordPress.',
						'sections'          => array(
							'description' => 'Security and privacy features for WordPress.',
							'changelog'   => '<h2>Archive release</h2><p>Packaged details.</p>',
						),
						'download_link'     => $package,
					);
					$preempt  = static function ( mixed $response, array $arguments, string $url ) use ( $metadata ): mixed {
						unset( $arguments );
						if ( 'https://console.presswow.com/wp-json/presswow-console/v1/plugins/presswow-security' !== $url ) {
							return $response;
						}

						return array(
							'headers'  => array(),
							'body'     => wp_json_encode( $metadata ),
							'response' => array(
								'code'    => 200,
								'message' => 'OK',
							),
							'cookies'  => array(),
							'filename' => null,
						);
					};

					add_filter( 'pre_http_request', $preempt, 10, 3 );
					require_once ABSPATH . 'wp-admin/includes/plugin-install.php';
					$result = plugins_api( 'plugin_information', array( 'slug' => 'presswow-security' ) );
					remove_filter( 'pre_http_request', $preempt, 10 );

					return new WP_REST_Response(
						array(
							'is_stdclass' => $result instanceof stdClass,
							'name'        => is_object( $result ) ? ( $result->name ?? null ) : null,
							'slug'        => is_object( $result ) ? ( $result->slug ?? null ) : null,
							'version'     => is_object( $result ) ? ( $result->version ?? null ) : null,
							'sections'    => is_object( $result ) ? ( $result->sections ?? null ) : null,
						)
					);
				},
			)
		);

		register_rest_route(
			'pwsec-e2e/v1',
			'/state',
			array(
				'methods'             => 'GET',
				'permission_callback' => $permission,
				'callback'            => static function (): WP_REST_Response {
					global $wpdb;

					return new WP_REST_Response(
						array(
							'credentials'         => (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}pwsec_passkey_credentials" ), // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table name.
							'signature_counter'   => (int) $wpdb->get_var( "SELECT COALESCE(MAX(signature_counter), 0) FROM {$wpdb->prefix}pwsec_passkey_credentials" ), // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table name.
							'ceremonies'          => (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}pwsec_passkey_ceremonies WHERE consumed_at IS NULL" ), // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table name.
							'consumed_ceremonies' => (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}pwsec_passkey_ceremonies WHERE consumed_at IS NOT NULL" ), // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table name.
							'rate_limits'         => (int) $wpdb->get_var( "SELECT COUNT(*) FROM {$wpdb->prefix}pwsec_passkey_rate_limits" ), // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table name.
						)
					);
				},
			)
		);

		register_rest_route(
			'pwsec-e2e/v1',
			'/mutate',
			array(
				'methods'             => 'POST',
				'permission_callback' => $permission,
				'callback'            => static function ( WP_REST_Request $request ): WP_REST_Response|WP_Error {
					global $wpdb;

					$data   = $request->get_json_params();
					$action = is_array( $data ) && is_string( $data['action'] ?? null ) ? $data['action'] : '';
					$table  = $wpdb->prefix . 'pwsec_passkey_ceremonies';

					if ( in_array( $action, array( 'expire_ceremony', 'set_ceremony_purpose', 'clone_ceremony' ), true ) ) {
						$source_token = is_string( $data['token'] ?? null ) ? $data['token'] : '';
						if ( 1 !== preg_match( '/^[A-Za-z0-9_-]{43}$/D', $source_token ) ) {
							return new WP_Error( 'pwsec_e2e_invalid_mutation', 'Invalid test mutation.', array( 'status' => 400 ) );
						}
						$source_hash = hash( 'sha256', $source_token, true );
					}

					if ( 'expire_ceremony' === $action ) {
						$updated = $wpdb->query(
							$wpdb->prepare(
								"UPDATE {$table} SET expires_at = %s WHERE token_hash = %s AND consumed_at IS NULL", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table name.
								gmdate( 'Y-m-d H:i:s', time() - 1 ),
								$source_hash
							)
						);
						return 1 === $updated
							? new WP_REST_Response( array( 'mutated' => true ) )
							: new WP_Error( 'pwsec_e2e_missing_ceremony', 'Missing test ceremony.', array( 'status' => 400 ) );
					}

					if ( 'set_ceremony_purpose' === $action ) {
						$purpose = is_string( $data['purpose'] ?? null ) ? $data['purpose'] : '';
						if ( ! in_array( $purpose, array( 'registration', 'recent-authentication' ), true ) ) {
							return new WP_Error( 'pwsec_e2e_invalid_mutation', 'Invalid test mutation.', array( 'status' => 400 ) );
						}
						$updated = $wpdb->query(
							$wpdb->prepare(
								"UPDATE {$table} SET purpose = %s WHERE token_hash = %s AND consumed_at IS NULL", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table name.
								$purpose,
								$source_hash
							)
						);
						return 1 === $updated
							? new WP_REST_Response( array( 'mutated' => true ) )
							: new WP_Error( 'pwsec_e2e_missing_ceremony', 'Missing test ceremony.', array( 'status' => 400 ) );
					}

					if ( 'clone_ceremony' === $action ) {
						$row = $wpdb->get_row(
							$wpdb->prepare(
								"SELECT * FROM {$table} WHERE token_hash = %s AND consumed_at IS NULL LIMIT 1", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table name.
								$source_hash
							),
							ARRAY_A
						);
						if ( ! is_array( $row ) ) {
							return new WP_Error( 'pwsec_e2e_missing_ceremony', 'Missing test ceremony.', array( 'status' => 400 ) );
						}
						// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Ceremony tokens use RFC 4648 base64url.
						$token = rtrim( strtr( base64_encode( random_bytes( 32 ) ), '+/', '-_' ), '=' );
						unset( $row['id'] );
						$row['token_hash']  = hash( 'sha256', $token, true );
						$row['consumed_at'] = null;
						return 1 === $wpdb->insert( $table, $row )
							? new WP_REST_Response( array( 'token' => $token ) )
							: new WP_Error( 'pwsec_e2e_clone_failed', 'Could not clone test ceremony.', array( 'status' => 500 ) );
					}

					if ( 'delete_credential' === $action ) {
						$deleted = $wpdb->delete(
							$wpdb->prefix . 'pwsec_passkey_credentials',
							array(
								'id'      => is_int( $data['record_id'] ?? null ) ? $data['record_id'] : 0,
								'user_id' => is_int( $data['user_id'] ?? null ) ? $data['user_id'] : 0,
							),
							array( '%d', '%d' )
						);
						return 1 === $deleted
							? new WP_REST_Response( array( 'mutated' => true ) )
							: new WP_Error( 'pwsec_e2e_missing_credential', 'Missing test credential.', array( 'status' => 400 ) );
					}

					if ( 'probe_rate_boundary' === $action || 'seed_rate_bucket' === $action ) {
						$bucket = is_string( $data['bucket'] ?? null ) ? $data['bucket'] : '';
						$scope  = is_string( $data['scope'] ?? null ) ? $data['scope'] : '';
						$limits = PressWOW\Security\Features\Passkeys\Rate_Limiter::LIMITS;
						if ( ! isset( $limits[ $bucket ] ) || ! in_array( $scope, array( 'network', 'global' ), true ) ) {
							return new WP_Error( 'pwsec_e2e_invalid_mutation', 'Invalid test mutation.', array( 'status' => 400 ) );
						}

						$limiter    = new PressWOW\Security\Features\Passkeys\Rate_Limiter( $wpdb );
						$bucket_key = 'global' === $scope ? $limiter->site_key( $bucket ) : $limiter->network_key( $bucket );
						$limit      = $limits[ $bucket ][ 'global' === $scope ? 1 : 0 ];
						$rate_table = $wpdb->prefix . 'pwsec_passkey_rate_limits';

						if ( 'seed_rate_bucket' === $action ) {
							$expires_at = gmdate( 'Y-m-d H:i:s', time() + PressWOW\Security\Features\Passkeys\Rate_Limiter::WINDOW_SECONDS );
							$replaced   = $wpdb->query(
								$wpdb->prepare(
									"REPLACE INTO {$rate_table} (bucket_key, attempts, expires_at) VALUES (%s, %d, %s)", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table name.
									$bucket_key,
									$limit,
									$expires_at
								)
							);
							return false !== $replaced
								? new WP_REST_Response( array( 'boundary' => null, 'boundary_allowed' => null, 'mutated' => true ) )
								: new WP_Error( 'pwsec_e2e_mutation_failed', 'Could not update test state.', array( 'status' => 500 ) );
						}

						$exists = (int) $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$rate_table} WHERE bucket_key = %s", $bucket_key ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table name.
						if ( $exists < 1 ) {
							return new WP_Error( 'pwsec_e2e_missing_rate_bucket', 'Missing test rate bucket.', array( 'status' => 400 ) );
						}

						$boundary = time();
						$replaced = $wpdb->query(
							$wpdb->prepare(
								"REPLACE INTO {$rate_table} (bucket_key, attempts, expires_at) VALUES (%s, %d, %s)", // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- Fixed plugin-owned table name.
								$bucket_key,
								$limit,
								gmdate( 'Y-m-d H:i:s', $boundary )
							)
						);
						if ( false === $replaced ) {
							return new WP_Error( 'pwsec_e2e_mutation_failed', 'Could not update test state.', array( 'status' => 500 ) );
						}
						$decision = ( new PressWOW\Security\Features\Passkeys\Rate_Limiter( $wpdb, static fn(): int => $boundary ) )->consume( $bucket );

						return new WP_REST_Response(
							array(
								'boundary'         => $boundary,
								'boundary_allowed' => $decision['allowed'],
								'mutated'          => true,
							)
						);
					}

					return new WP_Error( 'pwsec_e2e_invalid_mutation', 'Invalid test mutation.', array( 'status' => 400 ) );
				},
			)
		);

		register_rest_route(
			'pwsec-e2e/v1',
			'/runtime',
			array(
				'methods'             => 'GET',
				'permission_callback' => $permission,
				'callback'            => static function (): WP_REST_Response {
					return new WP_REST_Response(
						array(
							'scoped'   => array(
								'webauthn' => class_exists( 'PressWOW\\Security\\Vendor\\Webauthn\\PublicKeyCredential' ),
								'symfony'  => class_exists( 'PressWOW\\Security\\Vendor\\Symfony\\Component\\Serializer\\Serializer' ),
								'psr'      => interface_exists( 'PressWOW\\Security\\Vendor\\Psr\\Log\\LoggerInterface' ),
								'cbor'     => class_exists( 'PressWOW\\Security\\Vendor\\CBOR\\Decoder' ),
								'cose'     => class_exists( 'PressWOW\\Security\\Vendor\\Cose\\Key\\Key' ),
							),
							'unscoped' => array(
								'webauthn' => class_exists( 'Webauthn\\PublicKeyCredential', false ),
								'symfony'  => class_exists( 'Symfony\\Component\\Serializer\\Serializer', false ),
								'psr'      => interface_exists( 'Psr\\Log\\LoggerInterface', false ),
								'cbor'     => class_exists( 'CBOR\\Decoder', false ),
								'cose'     => class_exists( 'Cose\\Key\\Key', false ),
							),
						)
					);
				},
			)
		);
	}
);
