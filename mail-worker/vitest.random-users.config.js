import { defineWorkersConfig } from '@cloudflare/vitest-pool-workers/config';

export default defineWorkersConfig({
	test: {
		include: ['test/random-users*.spec.js'],
		poolOptions: {
			workers: {
				miniflare: {
					compatibilityDate: '2025-03-10',
					d1Databases: ['db'],
				},
			},
		},
	},
});
