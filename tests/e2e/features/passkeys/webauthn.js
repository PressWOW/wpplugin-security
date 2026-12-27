/**
 * Chromium virtual-authenticator helpers for real WebAuthn ceremonies.
 */

const { createHash, sign } = require( 'node:crypto' );

function decodeBase64Url( value ) {
	return Buffer.from(
		value.replace( /-/g, '+' ).replace( /_/g, '/' ),
		'base64'
	);
}

function encodeBase64Url( value ) {
	return Buffer.from( value )
		.toString( 'base64' )
		.replace( /\+/g, '-' )
		.replace( /\//g, '_' )
		.replace( /=+$/u, '' );
}

function resignAssertion( assertion, credential ) {
	const clientData = decodeBase64Url( assertion.response.clientDataJSON );
	const signedData = Buffer.concat( [
		decodeBase64Url( assertion.response.authenticatorData ),
		createHash( 'sha256' ).update( clientData ).digest(),
	] );
	assertion.response.signature = encodeBase64Url(
		sign( 'sha256', signedData, {
			format: 'der',
			key: Buffer.from( credential.privateKey, 'base64' ),
			type: 'pkcs8',
		} )
	);
}

async function addVirtualAuthenticator( page, overrides = {} ) {
	const session = await page.context().newCDPSession( page );
	await session.send( 'WebAuthn.enable' );
	const { authenticatorId } = await session.send(
		'WebAuthn.addVirtualAuthenticator',
		{
			options: {
				protocol: 'ctap2',
				ctap2Version: 'ctap2_1',
				transport: 'internal',
				hasResidentKey: true,
				hasUserVerification: true,
				isUserVerified: true,
				automaticPresenceSimulation: true,
				defaultBackupEligibility: true,
				defaultBackupState: true,
				...overrides,
			},
		}
	);

	return {
		authenticatorId,
		session,
		async credentials() {
			const result = await session.send( 'WebAuthn.getCredentials', {
				authenticatorId,
			} );
			return result.credentials;
		},
		async replaceCredential( credential, signCount ) {
			await session.send( 'WebAuthn.removeCredential', {
				authenticatorId,
				credentialId: credential.credentialId,
			} );
			await session.send( 'WebAuthn.addCredential', {
				authenticatorId,
				credential: {
					...credential,
					signCount,
				},
			} );
		},
		async remove() {
			await session
				.send( 'WebAuthn.removeVirtualAuthenticator', {
					authenticatorId,
				} )
				.catch( () => {} );
			await session.send( 'WebAuthn.disable' ).catch( () => {} );
			await session.detach().catch( () => {} );
		},
	};
}

module.exports = {
	addVirtualAuthenticator,
	resignAssertion,
};
