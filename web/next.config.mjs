/** @type {import('next').NextConfig} */
const nextConfig = {
  eslint: {
    ignoreDuringBuilds: true,
  },
  // Keep the dev-mode build badge out of the way of the workbench UI.
  devIndicators: { buildActivity: false, appIsrStatus: false },
};

export default nextConfig;
