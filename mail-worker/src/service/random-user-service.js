import BizError from '../error/biz-error.js';
import cryptoUtils from '../utils/crypto-utils.js';
import reqUtils from '../utils/req-utils.js';
import { t } from '../i18n/i18n.js';

export const MAX_RANDOM_USERS = 100;
const EMAIL_ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';
const PASSWORD_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789';

function randomString(length, alphabet) {
	const limit = 256 - (256 % alphabet.length);
	let value = '';
	while (value.length < length) {
		const bytes = crypto.getRandomValues(new Uint8Array(length * 2));
		for (const byte of bytes) {
			if (byte < limit) value += alphabet[byte % alphabet.length];
			if (value.length === length) break;
		}
	}
	return value;
}

async function fingerprint(password) {
	const hash = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(password));
	return Array.from(new Uint8Array(hash), byte => byte.toString(16).padStart(2, '0')).join('');
}

async function generateCredentials(count, domain) {
	const emails = new Set();
	const passwords = new Set();
	const credentials = [];
	for (let attempt = 0; credentials.length < count && attempt < count * 20; attempt++) {
		const email = `u${randomString(13, EMAIL_ALPHABET)}@${domain}`;
		const password = randomString(24, PASSWORD_ALPHABET);
		if (emails.has(email) || passwords.has(password)) continue;
		if (!/[A-Z]/.test(password) || !/[a-z]/.test(password) || !/[0-9]/.test(password)) continue;
		emails.add(email);
		passwords.add(password);
		const { salt, hash } = await cryptoUtils.hashPassword(password);
		credentials.push({ email, password, salt, hash, fingerprint: await fingerprint(password) });
	}
	if (credentials.length !== count) throw new BizError(t('randomUsersRetry'));
	return credentials;
}

const randomUserService = {
	async add(c, params) {
		const { count, type } = params;
		if (!Number.isInteger(count) || count < 1 || count > MAX_RANDOM_USERS) {
			throw new BizError(t('randomUsersCount', { max: MAX_RANDOM_USERS }), 400);
		}
		if (!Number.isSafeInteger(type) || type < 1) throw new BizError(t('roleNotExist'), 400);
		let domains = c.env.domain;
		if (typeof domains === 'string') {
			try { domains = JSON.parse(domains); } catch { domains = []; }
		}
		const domain = typeof params.domain === 'string' ? params.domain.trim().toLowerCase() : '';
		if (!Array.isArray(domains) || !domains.some(item => typeof item === 'string' && item.toLowerCase() === domain)) {
			throw new BizError(t('notEmailDomain'), 400);
		}
		const db = c.env.db;
		const role = await db.prepare('SELECT role_id, avail_domain FROM role WHERE role_id = ?').bind(type).first();
		if (!role) throw new BizError(t('roleNotExist'), 400);
		const allowedDomains = (role.avail_domain || '').split(',').map(item => item.trim().toLowerCase()).filter(Boolean);
		if (allowedDomains.length && !allowedDomains.includes(domain)) throw new BizError(t('noDomainPermAdd'), 403);

		// Retain only one-way fingerprints, including after a user is deleted. No plaintext passwords are persisted.
		await db.prepare(`CREATE TABLE IF NOT EXISTS random_user_credential (
			email TEXT PRIMARY KEY COLLATE NOCASE,
			password_fingerprint TEXT NOT NULL UNIQUE
		)`).run();
		const ip = reqUtils.getIp(c);
		const { os, browser, device } = reqUtils.getUserAgent(c);
		const now = new Date().toISOString().slice(0, 19).replace('T', ' ');
		for (let attempt = 0; attempt < 3; attempt++) {
			const credentials = await generateCredentials(count, domain);
			const statements = credentials.flatMap(item => [
				db.prepare('INSERT INTO random_user_credential (email, password_fingerprint) VALUES (?, ?)')
					.bind(item.email, item.fingerprint),
				db.prepare(`INSERT INTO user (email, password, salt, type, create_ip, active_ip, os, browser, device, active_time)
					VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
					.bind(item.email, item.hash, item.salt, type, ip, ip, os, browser, device, now),
				db.prepare(`INSERT INTO account (email, name, user_id)
					SELECT email, ?, user_id FROM user WHERE email = ? COLLATE NOCASE`)
					.bind(item.email.split('@')[0], item.email),
			]);
			try {
				// One D1 transaction: a collision or failed insert rolls back the entire batch.
				await db.batch(statements);
				return credentials.map(({ email, password }) => ({ email, password }));
			} catch (error) {
				const message = `${error.message} ${error.cause?.message || ''}`;
				if (!/UNIQUE constraint failed/i.test(message)) throw error;
			}
		}
		throw new BizError(t('randomUsersRetry'));
	},
};

export default randomUserService;
