const isPlainObject = ( v ) =>
	Boolean( v ) && typeof v === 'object' && ! Array.isArray( v );
const isArrayBuffer = ( v ) =>
	v instanceof ArrayBuffer ||
	Object.prototype.toString.call( v ) === '[object ArrayBuffer]';
const isBinary = ( v ) => isArrayBuffer( v ) || ArrayBuffer.isView( v );

function toUint8Array( value ) {
	if ( isArrayBuffer( value ) ) {
		return new Uint8Array( value );
	}
	if ( ArrayBuffer.isView( value ) ) {
		return new Uint8Array(
			value.buffer,
			value.byteOffset,
			value.byteLength
		);
	}
	throw new TypeError( 'Invalid WebAuthn binary value.' );
}

export function encodeBase64Url( value ) {
	let binary = '';
	for ( const byte of toUint8Array( value ) ) {
		binary += String.fromCharCode( byte );
	}
	return globalThis
		.btoa( binary )
		.replace( /\+/g, '-' )
		.replace( /\//g, '_' )
		.replace( /=+$/u, '' );
}

export function decodeBase64Url( value ) {
	if (
		typeof value !== 'string' ||
		! value.length ||
		value.length % 4 === 1 ||
		! /^[A-Za-z0-9_-]+$/.test( value )
	) {
		throw new TypeError( 'Invalid base64url value.' );
	}
	const base64 = value.replace( /-/g, '+' ).replace( /_/g, '/' );
	const padded = base64.padEnd(
		base64.length + ( ( 4 - ( base64.length % 4 ) ) % 4 ),
		'='
	);
	let binary;
	try {
		binary = globalThis.atob( padded );
	} catch {
		throw new TypeError( 'Invalid base64url value.' );
	}
	const bytes = Uint8Array.from( binary, ( ch ) => ch.charCodeAt( 0 ) );
	if ( encodeBase64Url( bytes.buffer ) !== value ) {
		throw new TypeError( 'Invalid base64url value.' );
	}
	return bytes.buffer;
}

const decodeDescriptors = ( list ) =>
	list.map( ( d ) => ( { ...d, id: decodeBase64Url( d.id ) } ) );

export function parseCreationOptions( options ) {
	if ( ! isPlainObject( options ) || ! isPlainObject( options.user ) ) {
		throw new TypeError( 'Invalid WebAuthn options.' );
	}
	const parsed = {
		...options,
		challenge: decodeBase64Url( options.challenge ),
		user: { ...options.user, id: decodeBase64Url( options.user.id ) },
	};
	if ( Array.isArray( parsed.excludeCredentials ) ) {
		parsed.excludeCredentials = decodeDescriptors(
			parsed.excludeCredentials
		);
	}
	return parsed;
}

export function parseRequestOptions( options ) {
	if ( ! isPlainObject( options ) ) {
		throw new TypeError( 'Invalid WebAuthn options.' );
	}
	const parsed = {
		...options,
		challenge: decodeBase64Url( options.challenge ),
	};
	if ( Array.isArray( parsed.allowCredentials ) ) {
		parsed.allowCredentials = decodeDescriptors( parsed.allowCredentials );
	}
	return parsed;
}

function serializeResponse( response ) {
	if ( ! isBinary( response.clientDataJSON ) ) {
		throw new TypeError( 'Invalid WebAuthn credential.' );
	}
	const serialized = {
		clientDataJSON: encodeBase64Url( response.clientDataJSON ),
	};

	if ( isBinary( response.attestationObject ) ) {
		serialized.attestationObject = encodeBase64Url(
			response.attestationObject
		);
		if ( typeof response.getTransports === 'function' ) {
			try {
				const transports = response.getTransports();
				if ( Array.isArray( transports ) ) {
					serialized.transports = transports.filter(
						( t ) => typeof t === 'string'
					);
				}
			} catch {
				// Optional WebAuthn transport list.
			}
		}
		return serialized;
	}

	if (
		! isBinary( response.authenticatorData ) ||
		! isBinary( response.signature )
	) {
		throw new TypeError( 'Invalid WebAuthn credential.' );
	}
	return {
		...serialized,
		authenticatorData: encodeBase64Url( response.authenticatorData ),
		signature: encodeBase64Url( response.signature ),
		userHandle:
			isBinary( response.userHandle ) &&
			response.userHandle.byteLength > 0
				? encodeBase64Url( response.userHandle )
				: null,
	};
}

export function serializeCredential( credential ) {
	if (
		credential &&
		! isBinary( credential.rawId ) &&
		typeof credential.toJSON === 'function'
	) {
		return credential.toJSON();
	}
	if (
		! credential ||
		typeof credential.id !== 'string' ||
		typeof credential.type !== 'string' ||
		! isBinary( credential.rawId ) ||
		! credential.response
	) {
		throw new TypeError( 'Invalid WebAuthn credential.' );
	}

	let clientExtensionResults = {};
	if ( typeof credential.getClientExtensionResults === 'function' ) {
		try {
			const ext = credential.getClientExtensionResults();
			if ( isPlainObject( ext ) ) {
				clientExtensionResults = ext;
			}
		} catch {
			// Ignore broken extension proxy errors.
		}
	}

	return {
		id: credential.id,
		rawId: encodeBase64Url( credential.rawId ),
		type: credential.type,
		authenticatorAttachment:
			credential.authenticatorAttachment === 'platform' ||
			credential.authenticatorAttachment === 'cross-platform'
				? credential.authenticatorAttachment
				: null,
		response: serializeResponse( credential.response ),
		clientExtensionResults,
	};
}

const hasMethod = ( method, creds, api ) =>
	Boolean( api && creds && typeof creds[ method ] === 'function' );

export const isWebAuthnAuthenticationAvailable = (
	credentials = globalThis.navigator?.credentials,
	credentialApi = globalThis.PublicKeyCredential
) => hasMethod( 'get', credentials, credentialApi );

export const isWebAuthnRegistrationAvailable = (
	credentials = globalThis.navigator?.credentials,
	credentialApi = globalThis.PublicKeyCredential
) => hasMethod( 'create', credentials, credentialApi );

export function parseSameOriginUrl( value, location ) {
	if (
		typeof value !== 'string' ||
		! value.length ||
		value.startsWith( '//' )
	) {
		return null;
	}
	try {
		const target = new URL( value, location.href );
		return target.origin === location.origin &&
			( target.protocol === 'http:' || target.protocol === 'https:' ) &&
			target.username === '' &&
			target.password === ''
			? target
			: null;
	} catch {
		return null;
	}
}

export const defaultRuntime = ( extra = {} ) => ( {
	document: globalThis.document,
	location: globalThis.location,
	fetch: ( ...args ) => globalThis.fetch( ...args ),
	credentials: globalThis.navigator?.credentials,
	credentialApi: globalThis.PublicKeyCredential,
	...extra,
} );

export function bootOnReady( globalKey, init ) {
	if ( typeof globalThis.document === 'undefined' ) {
		return;
	}
	const run = () =>
		globalThis[ globalKey ] && init( globalThis[ globalKey ] );
	if ( globalThis.document.readyState === 'loading' ) {
		globalThis.document.addEventListener( 'DOMContentLoaded', run, {
			once: true,
		} );
	} else {
		run();
	}
}

export async function requestJson( fetcher, url, body, headers = {} ) {
	const response = await fetcher( url, {
		method: 'POST',
		credentials: 'same-origin',
		headers: { 'Content-Type': 'application/json', ...headers },
		body: JSON.stringify( body ),
	} );
	if ( ! response.ok ) {
		throw new Error( 'Passkey request failed.' );
	}
	const data = await response.json();
	if ( ! isPlainObject( data ) ) {
		throw new Error( 'Passkey request failed.' );
	}
	return data;
}
