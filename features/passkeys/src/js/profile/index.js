import '../../css/profile.css';

import {
	isWebAuthnAuthenticationAvailable,
	isWebAuthnRegistrationAvailable,
	parseCreationOptions,
	parseRequestOptions,
	requestJson,
	serializeCredential,
} from '../shared/webauthn';

function defaultRuntime() {
	return {
		document: globalThis.document,
		location: globalThis.location,
		fetch: ( ...args ) => globalThis.fetch( ...args ),
		credentials: globalThis.navigator?.credentials,
		credentialApi: globalThis.PublicKeyCredential,
		// eslint-disable-next-line no-alert -- Destructive credential deletion requires explicit browser confirmation.
		confirm: ( message ) => globalThis.confirm( message ),
		reload: () => globalThis.location.reload(),
	};
}

export function resolveProfileRestRoot( value, location ) {
	if ( typeof value !== 'string' || value.length === 0 ) {
		return null;
	}

	let target;
	try {
		target = new URL( value, location.href );
	} catch {
		return null;
	}

	if (
		target.origin !== location.origin ||
		! [ 'http:', 'https:' ].includes( target.protocol ) ||
		target.username !== '' ||
		target.password !== '' ||
		target.hash !== ''
	) {
		return null;
	}

	const routeBase = '/pwsec/v1/passkeys/';
	const restRoute = target.searchParams.get( 'rest_route' );
	if ( restRoute !== null ) {
		if (
			restRoute !== routeBase ||
			[ ...target.searchParams.keys() ].length !== 1
		) {
			return null;
		}
	} else if (
		target.search !== '' ||
		! target.pathname.endsWith( routeBase )
	) {
		return null;
	}

	return target.href;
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
	const accessibleName = label || config.unlabelled;
	if ( input ) {
		input.value = label;
	}

	const description = row.querySelector( '[data-pwsec-label-description]' );
	if ( description ) {
		description.textContent = config.labelAccessible.replace(
			'%s',
			() => accessibleName
		);
	}
	row.querySelector( '[data-pwsec-rename]' )?.setAttribute(
		'aria-label',
		config.renameAccessible.replace( '%s', () => accessibleName )
	);
	row.querySelector( '[data-pwsec-delete]' )?.setAttribute(
		'aria-label',
		config.deleteAccessible.replace( '%s', () => accessibleName )
	);
}

export function initializeProfile( config, suppliedRuntime = {} ) {
	const runtime = { ...defaultRuntime(), ...suppliedRuntime };
	const root = runtime.document.querySelector( '[data-pwsec-passkeys]' );
	if ( ! root ) {
		return {};
	}

	const status = root.querySelector( '[data-pwsec-status]' );
	const error = root.querySelector( '[data-pwsec-error]' );

	const setStatus = ( message = '' ) => {
		if ( status ) {
			status.textContent = message;
		}
	};
	const setError = ( message = '' ) => {
		if ( error ) {
			error.textContent = message;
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

	const apiRequest = ( path, body ) =>
		requestJson( runtime.fetch, restRoot + path, body, {
			'X-WP-Nonce': root.dataset.restNonce,
		} );

	const pendingActions = new WeakSet();
	const runPending = async ( button, failureMessage, action ) => {
		if ( button && pendingActions.has( button ) ) {
			return;
		}
		if ( button ) {
			pendingActions.add( button );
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
				pendingActions.delete( button );
				button.disabled = false;
			}
		}
	};

	const confirmPassword = ( button ) =>
		runPending( button, config.confirmError, async () => {
			const currentPassword = passwordInput?.value || '';
			if ( passwordInput ) {
				passwordInput.value = '';
			}
			await apiRequest( 'recent-authentication/password', {
				password: currentPassword,
			} );
			runtime.reload();
		} );

	const confirmPasskey = ( button ) =>
		runPending( button, config.confirmError, async () => {
			if (
				! isWebAuthnAuthenticationAvailable(
					runtime.credentials,
					runtime.credentialApi
				)
			) {
				setStatus();
				setError( config.unsupported );
				return;
			}
			setStatus( config.waiting );
			const started = await apiRequest(
				'recent-authentication/passkey/start',
				{}
			);
			const credential = await runtime.credentials.get( {
				publicKey: parseRequestOptions( started.options ),
				mediation: 'required',
			} );
			if ( ! credential ) {
				throw new Error( 'Passkey request failed.' );
			}
			await apiRequest( 'recent-authentication/passkey/finish', {
				token: started.token,
				response: serializeCredential( credential ),
			} );
			runtime.reload();
		} );

	const addPasskey = ( button ) =>
		runPending( button, config.addError, async () => {
			if (
				! isWebAuthnRegistrationAvailable(
					runtime.credentials,
					runtime.credentialApi
				)
			) {
				setStatus();
				setError( config.unsupported );
				return;
			}
			setStatus( config.waiting );
			const started = await apiRequest( 'registration/start', {
				label: newLabelInput?.value || '',
			} );
			const credential = await runtime.credentials.create( {
				publicKey: parseCreationOptions( started.options ),
			} );
			if ( ! credential ) {
				throw new Error( 'Passkey request failed.' );
			}
			await apiRequest( 'registration/finish', {
				token: started.token,
				response: serializeCredential( credential ),
			} );
			setStatus( config.added );
			runtime.reload();
		} );

	const renameCredential = ( button, row ) =>
		runPending( button, config.renameError, async () => {
			const recordId = numericRecordId( row );
			const label = (
				row.querySelector( '[data-pwsec-label]' )?.value || ''
			).trim();
			await apiRequest(
				`credentials/${ root.dataset.userId }/${ recordId }/rename`,
				{ label }
			);
			updateCredentialLabels( row, label, config );
			setStatus( config.renamed );
		} );

	const deleteCredential = async ( button, row ) => {
		if ( ! runtime.confirm( config.deleteConfirm ) ) {
			return;
		}
		const deleteError =
			root.dataset.owner === 'true'
				? config.deleteError
				: config.adminDeleteError;
		await runPending( button, deleteError, async () => {
			const recordId = numericRecordId( row );
			await apiRequest(
				`credentials/${ root.dataset.userId }/${ recordId }/delete`,
				{}
			);
			setStatus( config.deleted );
			runtime.reload();
		} );
	};

	const actions = {
		confirmPassword,
		confirmPasskey,
		addPasskey,
		renameCredential,
		deleteCredential,
	};

	root.querySelector( '[data-pwsec-confirm-password]' )?.addEventListener(
		'click',
		( event ) => actions.confirmPassword( event.currentTarget )
	);
	root.querySelector( '[data-pwsec-confirm-passkey]' )?.addEventListener(
		'click',
		( event ) => actions.confirmPasskey( event.currentTarget )
	);
	root.querySelector( '[data-pwsec-add-passkey]' )?.addEventListener(
		'click',
		( event ) => actions.addPasskey( event.currentTarget )
	);
	passwordInput?.addEventListener( 'keydown', ( event ) => {
		if ( event.key === 'Enter' ) {
			event.preventDefault();
			actions.confirmPassword(
				root.querySelector( '[data-pwsec-confirm-password]' )
			);
		}
	} );
	newLabelInput?.addEventListener( 'keydown', ( event ) => {
		if ( event.key === 'Enter' ) {
			event.preventDefault();
			actions.addPasskey(
				root.querySelector( '[data-pwsec-add-passkey]' )
			);
		}
	} );
	root.querySelectorAll( '[data-pwsec-credential]' ).forEach( ( row ) => {
		row.querySelector( '[data-pwsec-rename]' )?.addEventListener(
			'click',
			( event ) => actions.renameCredential( event.currentTarget, row )
		);
		row.querySelector( '[data-pwsec-delete]' )?.addEventListener(
			'click',
			( event ) => actions.deleteCredential( event.currentTarget, row )
		);
	} );

	return actions;
}

function boot() {
	if ( globalThis.pwsecPasskeyProfile ) {
		initializeProfile( globalThis.pwsecPasskeyProfile );
	}
}

if ( typeof globalThis.document !== 'undefined' ) {
	if ( globalThis.document.readyState === 'loading' ) {
		globalThis.document.addEventListener( 'DOMContentLoaded', boot, {
			once: true,
		} );
	} else {
		boot();
	}
}
