import '../../css/profile.css';

import {
	bootOnReady,
	defaultRuntime,
	isWebAuthnAuthenticationAvailable,
	isWebAuthnRegistrationAvailable,
	parseCreationOptions,
	parseRequestOptions,
	parseSameOriginUrl,
	requestJson,
	serializeCredential,
} from '../shared/webauthn';

const ROUTE_BASE = '/pwsec/v1/passkeys/';

export function resolveProfileRestRoot( value, location ) {
	const target = parseSameOriginUrl( value, location );
	if ( ! target || target.hash !== '' ) {
		return null;
	}
	const restRoute = target.searchParams.get( 'rest_route' );
	if ( restRoute !== null ) {
		return restRoute === ROUTE_BASE &&
			[ ...target.searchParams.keys() ].length === 1
			? target.href
			: null;
	}
	return target.search === '' && target.pathname.endsWith( ROUTE_BASE )
		? target.href
		: null;
}

function numericRecordId( row ) {
	const value = row?.dataset.credentialId || '';
	if ( ! /^[1-9][0-9]*$/.test( value ) ) {
		throw new Error( 'Invalid passkey record.' );
	}
	return value;
}

function updateCredentialLabels( row, label, config ) {
	const input = row.querySelector( '[data-pwsec-label]' );
	const name = label || config.unlabelled;
	const fmt = ( tpl ) => tpl.replace( '%s', () => name );
	if ( input ) {
		input.value = label;
	}
	const desc = row.querySelector( '[data-pwsec-label-description]' );
	if ( desc ) {
		desc.textContent = fmt( config.labelAccessible );
	}
	row.querySelector( '[data-pwsec-rename]' )?.setAttribute(
		'aria-label',
		fmt( config.renameAccessible )
	);
	row.querySelector( '[data-pwsec-delete]' )?.setAttribute(
		'aria-label',
		fmt( config.deleteAccessible )
	);
}

export function initializeProfile( config, suppliedRuntime = {} ) {
	const runtime = {
		...defaultRuntime( {
			// eslint-disable-next-line no-alert -- Destructive credential deletion requires explicit browser confirmation.
			confirm: ( message ) => globalThis.confirm( message ),
			reload: () => globalThis.location.reload(),
		} ),
		...suppliedRuntime,
	};
	const root = runtime.document.querySelector( '[data-pwsec-passkeys]' );
	if ( ! root ) {
		return {};
	}

	const statusEl = root.querySelector( '[data-pwsec-status]' );
	const errorEl = root.querySelector( '[data-pwsec-error]' );
	const setStatus = ( message = '' ) => {
		if ( statusEl ) {
			statusEl.textContent = message;
		}
	};
	const setError = ( message = '' ) => {
		if ( errorEl ) {
			errorEl.textContent = message;
		}
	};

	const restRoot = resolveProfileRestRoot(
		config.restRoot,
		runtime.location
	);
	if ( ! restRoot ) {
		setError( config.genericError || '' );
		return {};
	}

	const passwordInput = root.querySelector( '[data-pwsec-current-password]' );
	const newLabelInput = root.querySelector( '[data-pwsec-new-label]' );
	const api = ( path, body ) =>
		requestJson( runtime.fetch, restRoot + path, body, {
			'X-WP-Nonce': root.dataset.restNonce,
		} );

	const pending = new WeakSet();
	const runPending = async ( button, failureMessage, action ) => {
		if ( button && pending.has( button ) ) {
			return;
		}
		if ( button ) {
			pending.add( button );
			button.disabled = true;
		}
		setError();
		try {
			await action();
		} catch {
			setStatus();
			setError( failureMessage || config.genericError );
		} finally {
			if ( button ) {
				pending.delete( button );
				button.disabled = false;
			}
		}
	};

	const runCeremony = ( button, opts ) =>
		runPending( button, opts.error, async () => {
			if (
				! opts.available( runtime.credentials, runtime.credentialApi )
			) {
				setStatus();
				setError( config.unsupported );
				return;
			}
			setStatus( config.waiting );
			const started = await api( opts.start, opts.body );
			const credential = await opts.invoke( started.options );
			if ( ! credential ) {
				throw new Error( 'Passkey request failed.' );
			}
			await api( opts.finish, {
				token: started.token,
				response: serializeCredential( credential ),
			} );
			if ( opts.status ) {
				setStatus( opts.status );
			}
			runtime.reload();
		} );

	const actions = {
		confirmPassword: ( button ) =>
			runPending( button, config.confirmError, async () => {
				const password = passwordInput?.value || '';
				if ( passwordInput ) {
					passwordInput.value = '';
				}
				await api( 'recent-authentication/password', { password } );
				runtime.reload();
			} ),
		confirmPasskey: ( button ) =>
			runCeremony( button, {
				available: isWebAuthnAuthenticationAvailable,
				start: 'recent-authentication/passkey/start',
				body: {},
				finish: 'recent-authentication/passkey/finish',
				error: config.confirmError,
				invoke: ( options ) =>
					runtime.credentials.get( {
						publicKey: parseRequestOptions( options ),
						mediation: 'required',
					} ),
			} ),
		addPasskey: ( button ) =>
			runCeremony( button, {
				available: isWebAuthnRegistrationAvailable,
				start: 'registration/start',
				body: { label: newLabelInput?.value || '' },
				finish: 'registration/finish',
				error: config.addError,
				status: config.added,
				invoke: ( options ) =>
					runtime.credentials.create( {
						publicKey: parseCreationOptions( options ),
					} ),
			} ),
		renameCredential: ( button, row ) =>
			runPending( button, config.renameError, async () => {
				const id = numericRecordId( row );
				const label = (
					row.querySelector( '[data-pwsec-label]' )?.value || ''
				).trim();
				await api(
					`credentials/${ root.dataset.userId }/${ id }/rename`,
					{ label }
				);
				updateCredentialLabels( row, label, config );
				setStatus( config.renamed );
			} ),
		deleteCredential: async ( button, row ) => {
			if ( ! runtime.confirm( config.deleteConfirm ) ) {
				return;
			}
			const err =
				root.dataset.owner === 'true'
					? config.deleteError
					: config.adminDeleteError;
			await runPending( button, err, async () => {
				await api(
					`credentials/${ root.dataset.userId }/${ numericRecordId( row ) }/delete`,
					{}
				);
				setStatus( config.deleted );
				runtime.reload();
			} );
		},
	};

	const clickHandlers = [
		[
			'[data-pwsec-confirm-password]',
			( b ) => actions.confirmPassword( b ),
		],
		[
			'[data-pwsec-confirm-passkey]',
			( b ) => actions.confirmPasskey( b ),
		],
		[ '[data-pwsec-add-passkey]', ( b ) => actions.addPasskey( b ) ],
		[
			'[data-pwsec-rename]',
			( b ) =>
				actions.renameCredential(
					b,
					b.closest( '[data-pwsec-credential]' )
				),
		],
		[
			'[data-pwsec-delete]',
			( b ) =>
				actions.deleteCredential(
					b,
					b.closest( '[data-pwsec-credential]' )
				),
		],
	];

	root.addEventListener( 'click', ( event ) => {
		const button = event.target?.closest?.( 'button' );
		if ( ! button || ! root.contains( button ) ) {
			return;
		}
		clickHandlers.find( ( [ sel ] ) => button.matches( sel ) )?.[ 1 ](
			button
		);
	} );

	root.addEventListener( 'keydown', ( event ) => {
		if ( event.key !== 'Enter' ) {
			return;
		}
		if ( event.target === passwordInput ) {
			event.preventDefault();
			actions.confirmPassword(
				root.querySelector( '[data-pwsec-confirm-password]' )
			);
		} else if ( event.target === newLabelInput ) {
			event.preventDefault();
			actions.addPasskey(
				root.querySelector( '[data-pwsec-add-passkey]' )
			);
		}
	} );

	return actions;
}

bootOnReady( 'pwsecPasskeyProfile', initializeProfile );
