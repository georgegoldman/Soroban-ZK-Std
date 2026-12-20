import robots from '@/app/robots';

describe('robots.ts', () => {
  const originalSiteUrl = process.env.NEXT_PUBLIC_SITE_URL;

  afterEach(() => {
    if (originalSiteUrl === undefined) {
      delete process.env.NEXT_PUBLIC_SITE_URL;
    } else {
      process.env.NEXT_PUBLIC_SITE_URL = originalSiteUrl;
    }
  });

  it('allows all crawlers and references the sitemap URL', () => {
    process.env.NEXT_PUBLIC_SITE_URL = 'https://example.com';

    const result = robots();

    expect(result).toEqual({
      rules: {
        userAgent: '*',
        allow: '/',
      },
      sitemap: 'https://example.com/sitemap.xml',
    });
  });

  it('falls back to the local origin when the site URL is not configured', () => {
    delete process.env.NEXT_PUBLIC_SITE_URL;

    const result = robots();

    expect(result.sitemap).toBe('http://localhost:3000/sitemap.xml');
  });
});
