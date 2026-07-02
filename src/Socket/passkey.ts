import { Boom } from '@hapi/boom'
import { createHash, randomBytes } from 'crypto'
import { proto } from '../../WAProto/index.js'
import type { AuthenticationCreds, BaileysEventEmitter, SignPasskeyAssertion } from '../Types'
import { aesEncryptGCM, Curve, hkdf } from '../Utils'
import type { ILogger } from '../Utils/logger'
import { type BinaryNode, getBinaryNodeChildBuffer, S_WHATSAPP_NET } from '../WABinary'

const DEVICE_TYPE = proto.DeviceProps.PlatformType.CHROME // = 1
const ENC_INFO = 'Pairing Information Encryption Key'

const sha256 = (buf: Uint8Array) => createHash('sha256').update(buf).digest()

// Crockford base32 (MSB-first), matching WhatsApp Web's WAWebAltDeviceLinkingBase32Encode.bytesToCrockford
const CROCKFORD = '0123456789ABCDEFGHJKMNPQRSTVWXYZ'
function bytesToCrockford(bytes: Uint8Array) {
	let bits = 0
	let value = 0
	let out = ''
	for (const b of bytes) {
		value = (value << 8) | b
		bits += 8
		while (bits >= 5) {
			out += CROCKFORD[(value >>> (bits - 5)) & 31]
			bits -= 5
		}
	}

	if (bits > 0) {
		out += CROCKFORD[(value << (5 - bits)) & 31]
	}

	return out
}

const b64urlToBuf = (s: string) => Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64')

type PasskeyHandlerConfig = {
	query: (node: BinaryNode) => Promise<BinaryNode>
	generateMessageTag: () => string
	authState: { creds: AuthenticationCreds }
	ev: BaileysEventEmitter
	logger: ILogger
	signPasskeyAssertion?: SignPasskeyAssertion
}

/**
 * Drives WhatsApp's passkey ("Shortcake") device-linking handshake.
 *
 * Wire the returned handlers to the matching notifications:
 *   - `passkey_prologue_request` -> onPrologueRequest
 *   - `crsc_continuation`        -> onCrscContinuation
 *
 * Flow:
 *   IN  <notification type=passkey_prologue_request><passkey_request_options>JSON
 *   ->  obtain a WebAuthn assertion via `signPasskeyAssertion`
 *   OUT GetRef IQ                     <- ref string
 *   OUT SetPasskeyPrologue IQ         (credential_id, webauthn_assertion, prologue_payload)
 *   IN  <notification type=crsc_continuation><primary_ephemeral_identity>
 *   OUT SetCompanionNonce IQ
 *   ->  derive verification code (emitted via 'passkey.verification-code')
 *   OUT SetEncryptedPairingRequest IQ (AES-GCM of PairingRequest)
 *   IN  server finalises the pairing (normal pair-success / device-identity)
 */
export const makePasskeyHandler = ({
	query,
	generateMessageTag,
	authState,
	ev,
	logger,
	signPasskeyAssertion
}: PasskeyHandlerConfig) => {
	// handshake state (one link attempt at a time)
	let keypair: { public: Uint8Array; private: Uint8Array } | undefined
	let companionNonce: Buffer | undefined
	let ref: string | undefined
	let busy = false

	const iqGet = (children: BinaryNode[]) =>
		query({
			tag: 'iq',
			attrs: { to: S_WHATSAPP_NET, xmlns: 'md', type: 'get', id: generateMessageTag() },
			content: children
		})
	const iqSet = (children: BinaryNode[]) =>
		query({
			tag: 'iq',
			attrs: { to: S_WHATSAPP_NET, xmlns: 'md', type: 'set', id: generateMessageTag() },
			content: children
		})

	const sendGetRef = async () => {
		const res = await iqGet([{ tag: 'ref', attrs: {} }])
		const refBuf = getBinaryNodeChildBuffer(res, 'ref')
		if (!refBuf) {
			throw new Boom('passkey GetRef: <ref> missing in response', { statusCode: 400 })
		}

		return Buffer.from(refBuf).toString('utf8')
	}

	const buildProloguePayload = (refStr: string) => {
		const kp = Curve.generateKeyPair()
		const nonce = randomBytes(32)
		const companionEphemeralIdentity = proto.CompanionEphemeralIdentity.encode({
			publicKey: kp.public,
			deviceType: DEVICE_TYPE,
			ref: refStr
		}).finish()
		const hash = sha256(Buffer.concat([companionEphemeralIdentity, nonce]))
		const prologuePayload = proto.ProloguePayload.encode({
			companionEphemeralIdentity,
			commitment: { hash }
		}).finish()
		keypair = kp
		companionNonce = nonce
		return Buffer.from(prologuePayload)
	}

	/** phase 1: server asks us to sign a passkey challenge and send the prologue */
	const onPrologueRequest = async (node: BinaryNode) => {
		if (busy) {
			logger.warn('passkey_prologue_request received while a handshake is in progress; ignoring')
			return
		}

		const optsBuf = getBinaryNodeChildBuffer(node, 'passkey_request_options')
		if (!optsBuf) {
			throw new Boom('passkey_request_options missing', { statusCode: 400 })
		}

		const options = JSON.parse(Buffer.from(optsBuf).toString('utf8'))
		// let the app observe/handle the passkey requirement
		ev.emit('passkey.request', options)

		if (!signPasskeyAssertion) {
			logger.error(
				'a passkey assertion was requested but no `signPasskeyAssertion` callback was configured; cannot link this device'
			)
			return
		}

		busy = true
		try {
			const assertion = await signPasskeyAssertion(options)
			const credentialId = b64urlToBuf(assertion.rawId)
			const assertionJsonBytes = Buffer.from(JSON.stringify(assertion), 'utf8')

			ref = await sendGetRef()
			const prologuePayload = buildProloguePayload(ref)

			await iqSet([
				{
					tag: 'passkey_prologue',
					attrs: {},
					content: [
						{ tag: 'credential_id', attrs: {}, content: credentialId },
						{ tag: 'webauthn_assertion', attrs: {}, content: assertionJsonBytes },
						{ tag: 'prologue_payload', attrs: {}, content: prologuePayload }
					]
				}
			])
			logger.info('passkey prologue sent, awaiting crsc_continuation')
		} catch (error) {
			busy = false
			logger.error({ trace: (error as Error)?.stack }, 'error while sending passkey prologue')
			throw error
		}
	}

	/** phase 2: primary sent its ephemeral identity -> finish with the encrypted pairing request */
	const onCrscContinuation = async (node: BinaryNode) => {
		const peiBuf = getBinaryNodeChildBuffer(node, 'primary_ephemeral_identity')
		if (!peiBuf) {
			throw new Boom('primary_ephemeral_identity missing', { statusCode: 400 })
		}

		if (!keypair || !companionNonce || !ref) {
			throw new Boom('crsc_continuation received before a passkey prologue', { statusCode: 400 })
		}

		try {
			const pei = proto.PrimaryEphemeralIdentity.decode(Buffer.from(peiBuf))
			const primaryPub = Buffer.from(pei.publicKey!)
			const primaryNonce = Buffer.from(pei.nonce!)
			if (primaryPub.length !== 32 || primaryNonce.length !== 32) {
				throw new Boom('invalid PrimaryEphemeralIdentity (pub/nonce != 32)', { statusCode: 400 })
			}

			await iqSet([{ tag: 'companion_nonce', attrs: {}, content: companionNonce }])

			// verification code = Crockford( primaryNonce[0..5] XOR sha256(companionNonce || primaryPub)[0..5] )
			const h = sha256(Buffer.concat([companionNonce, primaryPub]))
			const xored = Buffer.alloc(5)
			for (let i = 0; i < 5; i++) {
				xored[i] = primaryNonce[i]! ^ h[i]!
			}

			const code = bytesToCrockford(xored)
			ev.emit('passkey.verification-code', { code })
			logger.info({ code }, 'passkey linking verification code (compare with the code shown on the primary device)')

			// encryption key = HKDF( ECDH(companionPriv, primaryPub),
			//   salt="Companion Pairing <deviceType> with ref <ref>", info="Pairing Information Encryption Key", 32 )
			const shared = Curve.sharedKey(keypair.private, primaryPub)
			const salt = Buffer.from(`Companion Pairing ${DEVICE_TYPE} with ref ${ref}`, 'utf8')
			const encryptionKey = hkdf(shared, 32, { salt, info: ENC_INFO })

			const creds = authState.creds
			const pairingRequest = proto.PairingRequest.encode({
				companionPublicKey: creds.noiseKey.public,
				companionIdentityKey: creds.signedIdentityKey.public,
				advSecret: Buffer.from(creds.advSecretKey, 'base64')
			}).finish()

			const iv = randomBytes(12)
			const encryptedPayload = aesEncryptGCM(Buffer.from(pairingRequest), encryptionKey, iv, Buffer.alloc(0))
			const encryptedPairingRequest = proto.EncryptedPairingRequest.encode({ encryptedPayload, iv }).finish()

			await iqSet([{ tag: 'encrypted_pairing_request', attrs: {}, content: Buffer.from(encryptedPairingRequest) }])
			logger.info('passkey encrypted pairing request sent; awaiting pairing completion')
		} finally {
			busy = false
		}
	}

	return { onPrologueRequest, onCrscContinuation }
}
