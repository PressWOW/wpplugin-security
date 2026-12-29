import '../../css/login.css';

import {
	bootOnReady,
	defaultRuntime,
	isWebAuthnAuthenticationAvailable,
	parseRequestOptions,
	parseSameOriginUrl,
	requestJson,
	serializeCredential,
} from '../shared/webauthn';

export const resolveSafeRedirect = ( value, location ) =>
	parseSameOriginUrl( value, location )?.href ?? null;

export function initializeLogin( config, suppliedRuntime = {} ) {
	const runtime = { ...defaultRuntime(), ...suppliedRuntime };
	const form = runtime.document.querySelector( '#loginform' );
	const root = runtime.document.querySelector( '[data-pwsec-passkey-login]' );
	const button = root?.querySelector( '[data-pwsec-passkey-submit]' );
	const errorEl = root?.querySelector( '[data-pwsec-passkey-error]' );

	if (
		! form ||
		! root ||
		! button ||
		! isWebAuthnAuthenticationAvailable(
			runtime.credentials,
			runtime.credentialApi
		)
	) {
		const settled = Promise.resolve();
		return { start: () => settled };
	}

	root.hidden = false;
	const isInterim = Boolean( form.querySelector( '[name="interim-login"]' ) );
	const isCustomizer = Boolean(
		form.querySelector( '[name="customize-login"]' )
	);

	const setError = ( message = '' ) => {
		if ( errorEl ) {
			errorEl.textContent = message;
			errorEl.hidden = ! message;
		}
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

		let credential;
		try {
			credential = await runtime.credentials.get( {
				publicKey: parseRequestOptions( started.options ),
				mediation: 'required',
			} );
		} catch ( caught ) {
			if (
				caught?.name === 'AbortError' ||
				caught?.name === 'NotAllowedError'
			) {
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
		const redirect = resolveSafeRedirect(
			isInterim ? config.interimSuccessUrl : finished.redirect,
			runtime.location
		);
		if ( ! redirect ) {
			throw new Error( 'Passkey request failed.' );
		}

		if ( isInterim && isCustomizer ) {
			const target = new URL( redirect );
			target.searchParams.set( 'customize-login', '1' );
			runtime.location.assign( target.href );
			return;
		}
		runtime.location.assign( redirect );
	};

	let inFlight = null;
	const start = () => {
		if ( inFlight ) {
			return inFlight;
		}
		setError();
		button.disabled = true;
		inFlight = authenticate()
			.catch( () =>
				setError(
					typeof config.loginError === 'string'
						? config.loginError
						: ''
				)
			)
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
	return { start };
}

bootOnReady( 'pwsecPasskeyLogin', initializeLogin );
