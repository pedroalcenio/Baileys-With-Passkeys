/**
 * Types for WebAuthn passkey-based device linking (WhatsApp's "Shortcake" handshake).
 *
 * WhatsApp can require a WebAuthn passkey assertion when linking a new companion device.
 * Baileys cannot produce a WebAuthn assertion on its own (it has no browser/authenticator),
 * so the assertion must be supplied by the application through the `signPasskeyAssertion`
 * socket-config callback — e.g. relayed from the phone's web.whatsapp.com browser, or
 * produced by a native WebAuthn signer.
 */

/** Mirrors the `PublicKeyCredentialRequestOptions` the server asks the client to sign. */
export type PasskeyRequestOptions = {
	/** base64url-encoded challenge */
	challenge: string
	timeout?: number
	rpId: string
	allowCredentials?: { type: string; id: string; transports?: string[] }[]
	userVerification?: string
	extensions?: { [key: string]: unknown }
}

/**
 * A WebAuthn assertion — the JSON shape returned by `navigator.credentials.get`,
 * with all binary fields base64url-encoded.
 */
export type PasskeyAssertion = {
	id: string
	/** base64url-encoded credential raw id */
	rawId: string
	type: string
	response: {
		/** base64url */
		clientDataJSON: string
		/** base64url */
		authenticatorData: string
		/** base64url */
		signature: string
		/** base64url, may be null */
		userHandle?: string | null
	}
}

/** Callback that produces a WebAuthn assertion for the given request options. */
export type SignPasskeyAssertion = (options: PasskeyRequestOptions) => Promise<PasskeyAssertion>
