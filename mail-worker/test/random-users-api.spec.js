import { beforeEach, describe, expect, it, vi } from 'vitest';

vi.mock('../src/service/user-service', () => ({ default: { add: vi.fn(), updateUserInfo: vi.fn() } }));
vi.mock('../src/service/perm-service', () => ({ default: { userPermKeys: vi.fn() } }));
vi.mock('../src/utils/jwt-utils', () => ({ default: { verifyToken: vi.fn() } }));
vi.mock('../src/service/random-user-service', () => ({ default: { add: vi.fn() } }));

import app from '../src/hono/hono';
import '../src/security/security';
import '../src/api/user-api';
import userService from '../src/service/user-service';
import permService from '../src/service/perm-service';
import jwtUtils from '../src/utils/jwt-utils';
import randomUserService from '../src/service/random-user-service';
import constant from '../src/const/constant';

const bindings = {
	admin: 'admin@example.com',
	kv: { get: async () => ({ tokens: ['session'], user: { userId: 1, email: 'staff@example.com' } }) },
};
const request = (path = '/user/addRandom') => new Request(`https://example.com${path}`, {
	method: 'POST',
	headers: { 'Content-Type': 'application/json', Authorization: 'session' },
	body: JSON.stringify({ count: 2, domain: 'example.com', type: 1 }),
});

beforeEach(() => {
	vi.clearAllMocks();
	jwtUtils.verifyToken.mockResolvedValue({ userId: 1, token: 'session', gen: constant.AUTH_GEN });
	permService.userPermKeys.mockResolvedValue(['user:add']);
	randomUserService.add.mockResolvedValue([{ email: 'example@example.com', password: 'test-generated-password' }]);
});

describe('admin user creation routes', () => {
	it('requires authentication before generating credentials', async () => {
		jwtUtils.verifyToken.mockResolvedValue(null);
		const response = await app.fetch(request(), bindings);
		expect((await response.json()).code).toBe(401);
		expect(randomUserService.add).not.toHaveBeenCalled();
	});

	it('requires the existing user:add permission', async () => {
		permService.userPermKeys.mockResolvedValue([]);
		const response = await app.fetch(request(), bindings);
		expect((await response.json()).code).toBe(403);
		expect(randomUserService.add).not.toHaveBeenCalled();
	});

	it('returns credentials only to an authorized request and forbids response caching', async () => {
		const response = await app.fetch(request(), bindings);
		expect((await response.json()).data.users).toHaveLength(1);
		expect(response.headers.get('Cache-Control')).toBe('no-store');
		expect(randomUserService.add).toHaveBeenCalledOnce();
	});

	it('keeps ordinary creation on its original service and response shape', async () => {
		const response = await app.fetch(request('/user/add'), bindings);
		expect(await response.json()).toEqual({ code: 200, message: 'success', data: null });
		expect(userService.add).toHaveBeenCalledOnce();
		expect(randomUserService.add).not.toHaveBeenCalled();
	});
});
