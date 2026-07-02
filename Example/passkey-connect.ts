/**
 * Example: linking a companion device when WhatsApp requires a WebAuthn passkey.
 *
 * Baileys cannot sign a WebAuthn assertion itself, so you provide `signPasskeyAssertion`.
 * It receives the server's `PasskeyRequestOptions` and must return a `PasskeyAssertion`
 * (the JSON shape of `navigator.credentials.get`, base64url fields). How you obtain it is
 * up to you — e.g. relay the challenge to the phone's web.whatsapp.com browser and have it
 * run `navigator.credentials.get`, or use a native WebAuthn signer.
 *
 * Run: NUMBER=15551234567 ts-node Example/passkey-connect.ts
 */
import makeWASocket, {
	Browsers,
	DisconnectReason,
	type PasskeyAssertion,
	type PasskeyRequestOptions,
	useMultiFileAuthState
} from '../src'
import { Boom } from '@hapi/boom'
import P from 'pino'

const logger = P({ level: 'info' })
const NUMBER = process.env.NUMBER || ''

/**
 * Obtain a WebAuthn assertion for the given options. Replace the body with your own
 * signer (phone-browser relay, native authenticator, etc.). It must resolve with a
 * PasskeyAssertion whose `response` fields are base64url-encoded.
 */
async function signPasskeyAssertion(options: PasskeyRequestOptions): Promise<PasskeyAssertion> {
	logger.info({ challenge: options.challenge, rpId: options.rpId }, 'passkey assertion requested — sign it and return')
	// TODO: relay `options` to a real authenticator and return its assertion.
	throw new Error('implement signPasskeyAssertion (relay to phone browser or native signer)')
}

async function connect() {
	const { state, saveCreds } = await useMultiFileAuthState('auth-passkey')

	const sock = makeWASocket({
		auth: state,
		logger,
		browser: Browsers.ubuntu('Chrome'),
		// give yourself time to produce the assertion before the pairing window rotates
		qrTimeout: 300_000,
		signPasskeyAssertion
	})

	sock.ev.on('creds.update', saveCreds)

	// observe the passkey requirement + verification code (purely informational)
	sock.ev.on('passkey.request', options => logger.info({ options }, 'server asked for a passkey'))
	sock.ev.on('passkey.verification-code', ({ code }) => logger.info(`compare this on your phone: ${code}`))

	sock.ev.on('connection.update', update => {
		const { connection, lastDisconnect } = update
		if (connection === 'open') {
			logger.info('connected ✅')
		} else if (connection === 'close') {
			const shouldReconnect = (lastDisconnect?.error as Boom)?.output?.statusCode !== DisconnectReason.loggedOut
			logger.info({ shouldReconnect }, 'connection closed')
			if (shouldReconnect) {
				connect()
			}
		}
	})

	// pairing-code flow (works together with the passkey handshake)
	if (!sock.authState.creds.registered && NUMBER) {
		setTimeout(async () => {
			const code = await sock.requestPairingCode(NUMBER)
			logger.info(`pairing code: ${code}`)
		}, 3000)
	}
}

connect()
