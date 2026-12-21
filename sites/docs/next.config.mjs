import { createMDX } from 'fumadocs-mdx/next';

const withMDX = createMDX();
export default withMDX({
  reactStrictMode: true,
  poweredByHeader: false,
  experimental: { cpus: 2 },
});
