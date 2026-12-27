import '../../css/login.css';

import {
	isWebAuthnAuthenticationAvailable,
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
	};
}

function isCancellationError( error ) {
	return (
		Boolean( error ) &&
		( error.name === 'AbortError' || error.name === 'NotAllowedError' )
	);
}

export function resolveSafeRedirect( value, location ) {
	if (
		typeof value !== 'string' ||
		value.length === 0 ||
		value.startsWith( '//' )
	) {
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
		target.password !== ''
	) {
		return null;
	}

	return target.href;
}

export function initializeLogin( config, suppliedRuntime = {} ) {
	const runtime = {
		...defaultRuntime(),
		...suppliedRuntime,
	};
	const settled = Promise.resolve();
	const inactive = {
		start: () => settled,
	};
	const form = runtime.document.querySelector( '#loginform' );
	const root = runtime.document.querySelector( '[data-pwsec-passkey-login]' );
	const button = root?.querySelector( '[data-pwsec-passkey-submit]' );
	const errorElement = root?.querySelector( '[data-pwsec-passkey-error]' );

	if (
		! form ||
		! root ||
		! button ||
		! isWebAuthnAuthenticationAvailable(
			runtime.credentials,
			runtime.credentialApi
		)
	) {
		return inactive;
	}

	root.hidden = false;
	const isInterimLogin = Boolean(
		form.querySelector( '[name="interim-login"]' )
	);
	const isCustomizerLogin = Boolean(
		form.querySelector( '[name="customize-login"]' )
	);

	const clearError = () => {
		if ( errorElement ) {
			errorElement.textContent = '';
			errorElement.hidden = true;
		}
	};

	const showError = () => {
		if ( ! errorElement ) {
			return;
		}
		const message =
			typeof config.loginError === 'string' ? config.loginError : '';
		errorElement.textContent = message;
		errorElement.hidden = message.length === 0;
	};

	const authenticate = async () => {
		const started = await requestJson( runtime.fetch, config.startUrl, {
			remember: true,
			redirect:
				runtime.document.querySelector( '[name="redirect_to"]' )
					?.value || '',
		} );
		if ( typeof started.token !== 'string' || ! started.token ) {
			throw new Error( 'Passkey request failed.' );
		}

		const publicKey = parseRequestOptions( started.options );
		let credential;
		try {
			credential = await runtime.credentials.get( {
				publicKey,
				mediation: 'required',
			} );
		} catch ( caught ) {
			if ( isCancellationError( caught ) ) {
				return;
			}
			throw caught;
		}
		if ( ! credential ) {
			return;
		}

		const finished = await requestJson( runtime.fetch, config.finishUrl, {
			token: started.token,
			response: serializeCredential( credential ),
		} );

		if ( isInterimLogin ) {
			const interimRedirect = resolveSafeRedirect(
				config.interimSuccessUrl,
				runtime.location
			);
			if ( ! interimRedirect ) {
				throw new Error( 'Passkey request failed.' );
			}
			const target = new URL( interimRedirect );
			if ( isCustomizerLogin ) {
				target.searchParams.set( 'customize-login', '1' );
			}
			runtime.location.assign( target.href );
			return;
		}

		const redirect = resolveSafeRedirect(
			finished.redirect,
			runtime.location
		);
		if ( ! redirect ) {
			throw new Error( 'Passkey request failed.' );
		}
		runtime.location.assign( redirect );
	};

	let inFlight = null;
	const start = () => {
		if ( inFlight ) {
			return inFlight;
		}

		clearError();
		button.disabled = true;
		inFlight = authenticate()
			.catch( () => {
				showError();
			} )
			.finally( () => {
				button.disabled = false;
				inFlight = null;
			} );
		return inFlight;
	};

	button.addEventListener( 'click', ( event ) => {
		event.preventDefault();
		start();
	} );

	return {
		start,
	};
}

function boot() {
	if ( globalThis.pwsecPasskeyLogin ) {
		initializeLogin( globalThis.pwsecPasskeyLogin );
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
