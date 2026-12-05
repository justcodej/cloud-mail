import { env } from 'cloudflare:test';
import { beforeEach, afterEach, describe, expect, it, vi } from 'vitest';
import randomUserService from '../src/service/random-user-service';
import cryptoUtils from '../src/utils/crypto-utils';

const context = (domain = ['example.com']) => ({
	env: { db: env.db, domain },
	req: { header: () => undefined },
});
const create = (count = 3, extra = {}) => randomUserService.add(context(), { count, type: 1, domain: 'example.com', ...extra });

function seededRandom() {
	let seed = 123456;
	vi.spyOn(crypto, 'getRandomValues').mockImplementation(array => {
		for (let i = 0; i < array.length; i++) {
			seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
			array[i] = seed >>> 24;
		}
		return array;
	});
	return () => { seed = 123456; };
}

beforeEach(async () => {
	await env.db.batch([
		"CREATE TABLE role (role_id INTEGER PRIMARY KEY, avail_domain TEXT DEFAULT '')",
		'INSERT INTO role (role_id) VALUES (1)',
		"INSERT INTO role (role_id, avail_domain) VALUES (2, 'other.com')",
		`CREATE TABLE user (user_id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE COLLATE NOCASE, password TEXT,
			salt TEXT, type INTEGER, create_ip TEXT, active_ip TEXT, os TEXT, browser TEXT, device TEXT, active_time TEXT)`,
		`CREATE TABLE account (account_id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT UNIQUE COLLATE NOCASE,
			name TEXT, user_id INTEGER NOT NULL)`,
	].map(query => env.db.prepare(query)));
});
afterEach(() => vi.restoreAllMocks());

describe('random user creation with D1', () => {
	it('creates 100 distinct login users and their own mailboxes, storing hashes only', async () => {
		const rows = await create(100);
		expect(rows).toHaveLength(100);
		expect(new Set(rows.map(row => row.email)).size).toBe(100);
		expect(new Set(rows.map(row => row.password)).size).toBe(100);
		const { results: users } = await env.db.prepare('SELECT * FROM user').all();
		const { results: accounts } = await env.db.prepare('SELECT * FROM account').all();
		const { results: history } = await env.db.prepare('SELECT * FROM random_user_credential').all();
		expect(users).toHaveLength(100);
		expect(accounts).toHaveLength(100);
		expect(history).toHaveLength(100);
		for (const row of rows) {
			expect(row.email).toMatch(/^u[a-z2-9]{13}@example\.com$/);
			expect(row.password).toHaveLength(24);
			const user = users.find(user => user.email === row.email);
			expect(await cryptoUtils.verifyPassword(row.password, user.salt, user.password)).toBe(true);
			expect(user.type).toBe(1);
			expect(accounts.find(account => account.email === row.email).user_id).toBe(user.user_id);
			expect(JSON.stringify([...users, ...history])).not.toContain(row.password);
		}
	});

	it.each([0, -1, 101, 1.5, '2', null, undefined])('rejects an invalid quantity %s before creating users', async count => {
		await expect(create(count, { count })).rejects.toMatchObject({ code: 400 });
		expect(await env.db.prepare('SELECT COUNT(*) AS n FROM user').first('n')).toBe(0);
	});

	it('rejects unknown domains, missing roles, and a role that cannot receive on the chosen domain', async () => {
		await expect(create(1, { domain: 'not-configured.com' })).rejects.toMatchObject({ code: 400 });
		await expect(create(1, { type: 999 })).rejects.toMatchObject({ code: 400 });
		await expect(create(1, { type: 0 })).rejects.toMatchObject({ code: 400 });
		await expect(create(1, { type: 2 })).rejects.toMatchObject({ code: 403 });
	});

	it('supports a JSON domain setting and the selected role', async () => {
		const rows = await randomUserService.add(context('["other.com"]'), { count: 1, domain: 'other.com', type: 2 });
		expect(rows[0].email).toMatch(/@other\.com$/);
		expect(await env.db.prepare('SELECT type FROM user').first('type')).toBe(2);
	});

	it('regenerates credentials when a previous batch collides, even after its user is deleted', async () => {
		const reset = seededRandom();
		const first = await create(1);
		await env.db.batch([env.db.prepare('DELETE FROM account'), env.db.prepare('DELETE FROM user')]);
		reset();
		const second = await create(1);
		expect(second[0].email).not.toBe(first[0].email);
		expect(second[0].password).not.toBe(first[0].password);
		expect(await env.db.prepare('SELECT COUNT(*) AS n FROM random_user_credential').first('n')).toBe(2);
		expect(await env.db.prepare('SELECT COUNT(*) AS n FROM user').first('n')).toBe(1);
	});

	it('also rejects a previously generated password when the email itself does not collide', async () => {
		const reset = seededRandom();
		const first = await create(1);
		await env.db.batch([
			env.db.prepare('DELETE FROM account'),
			env.db.prepare('DELETE FROM user'),
			env.db.prepare("UPDATE random_user_credential SET email = 'history@other.com'"),
		]);
		reset();
		const second = await create(1);
		expect(second[0].password).not.toBe(first[0].password);
		expect(await env.db.prepare('SELECT COUNT(*) AS n FROM random_user_credential').first('n')).toBe(2);
	});

	it('does not overwrite an existing mailbox alias owned by someone else', async () => {
		const reset = seededRandom();
		const first = await create(1);
		await env.db.batch([
			env.db.prepare('DELETE FROM user'),
			env.db.prepare('DELETE FROM random_user_credential'),
			env.db.prepare('UPDATE account SET user_id = 999'),
		]);
		reset();
		const second = await create(1);
		expect(second[0].email).not.toBe(first[0].email);
		expect(await env.db.prepare('SELECT user_id FROM account WHERE email = ?').bind(first[0].email).first('user_id')).toBe(999);
		expect(await env.db.prepare('SELECT COUNT(*) AS n FROM user').first('n')).toBe(1);
		expect(await env.db.prepare('SELECT COUNT(*) AS n FROM account').first('n')).toBe(2);
	});

	it('rolls back users and credential reservations when a mailbox insert fails', async () => {
		await env.db.prepare(`CREATE TRIGGER deny_mailbox BEFORE INSERT ON account
			BEGIN SELECT RAISE(ABORT, 'mailbox insert failed'); END`).run();
		await expect(create(3)).rejects.toThrow(/mailbox insert failed/);
		for (const table of ['user', 'account', 'random_user_credential']) {
			expect(await env.db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).first('n')).toBe(0);
		}
	});

	it('creates independent accounts for simultaneous batches', async () => {
		const [a, b] = await Promise.all([create(10), create(10)]);
		expect(new Set([...a, ...b].map(row => row.email)).size).toBe(20);
		expect(await env.db.prepare('SELECT COUNT(*) AS n FROM user').first('n')).toBe(20);
		expect(await env.db.prepare('SELECT COUNT(*) AS n FROM account').first('n')).toBe(20);
	});
});
